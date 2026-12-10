//! File tools (ADM-04) on copies of the test file.

mod common;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use basecraft_server::tools::{self, Login};
use fmstore::copies::CopyKind;

fn admin() -> Login {
    Login {
        user: "Admin".into(),
        password: "test123".into(),
    }
}

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| panic!("{e:?}"))
}

fn table_data(path: &Path, key: Option<&str>) -> u64 {
    let f = ok(tools::open(path, key));
    ok(tools::sizes(&f)).iter().map(|t| t.data(false)).sum()
}

fn run(args: &str) -> Result<String, String> {
    tools::run(&tools::Args::parse(args.split('|').map(String::from))?)
}

#[test]
fn copies() {
    let (dir, _) = common::build("tool-copies");
    let src = dir.join("Test.fmp12");
    for (kind, name) in [
        (CopyKind::Copy, "c.fmp12"),
        (CopyKind::Compacted, "z.fmp12"),
        (CopyKind::Clone, "k.fmp12"),
        (CopyKind::SelfContained, "s.fmp12"),
    ] {
        let to = dir.join(name);
        ok(tools::copy(&src, &admin(), None, kind, &to, false));
        assert!(basecraft_server::backup::verify(&ok(std::fs::read(&to))));
        let data = table_data(&to, None);
        assert_eq!(data == 0, kind == CopyKind::Clone, "{kind:?}");
        // The copy keeps the accounts.
        ok(tools::full_access(&ok(tools::open(&to, None)), &admin()));
    }
    // An existing target only with -force; never the source.
    let to = dir.join("c.fmp12");
    assert!(tools::copy(&src, &admin(), None, CopyKind::Copy, &to, false).is_err());
    ok(tools::copy(&src, &admin(), None, CopyKind::Copy, &to, true));
    assert!(tools::copy(&src, &admin(), None, CopyKind::Copy, &src, true).is_err());
    // Default target name.
    assert_eq!(
        ok(run(&format!("--copy|{}|Admin|test123", src.display()))),
        dir.join("Test Copy.fmp12").display().to_string()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn needs_full_access() {
    let (dir, _) = common::build("tool-access");
    let src = dir.join("Test.fmp12");
    let to = dir.join("out.fmp12");
    let bad = [
        ("Admin", "wrong"),
        ("user", "test123"),
        ("nobody", "test123"),
    ];
    for (u, p) in bad {
        let l = Login {
            user: u.into(),
            password: p.into(),
        };
        assert!(tools::copy(&src, &l, None, CopyKind::Copy, &to, false).is_err());
        assert!(tools::change_account_password(&src, &l, None, "user", "x").is_err());
        let new = tools::NewKey {
            passcode: "k".into(),
            shared_id: "id".into(),
            hint: String::new(),
        };
        assert!(tools::enable_encryption(&src, &l, None, &new, &to, false).is_err());
    }
    assert!(!to.exists());
    // No account given: refused before anything is read.
    assert!(run(&format!("--clone|{}", src.display())).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn encryption() {
    let (dir, _) = common::build("tool-ear");
    let src = dir.join("Test.fmp12");
    let enc = dir.join("enc.fmp12");
    let new = tools::NewKey {
        passcode: "first key".into(),
        shared_id: "shared".into(),
        hint: "the first".into(),
    };
    ok(tools::enable_encryption(
        &src,
        &admin(),
        None,
        &new,
        &enc,
        false,
    ));
    let bytes = ok(std::fs::read(&enc));
    assert!(fmstore::ear::is_encrypted(&bytes));
    assert_eq!(fmstore::ear::hint(&bytes).as_deref(), Some("the first"));
    assert!(tools::open(&enc, None).is_err());
    assert!(tools::open(&enc, Some("wrong")).is_err());
    assert_eq!(table_data(&enc, Some("first key")), table_data(&src, None));
    // A copy of an encrypted file stays encrypted.
    let c = dir.join("enc copy.fmp12");
    ok(tools::copy(&src, &admin(), None, CopyKind::Copy, &c, false));
    ok(tools::copy(
        &enc,
        &admin(),
        Some("first key"),
        CopyKind::Compacted,
        &c,
        true,
    ));
    assert!(fmstore::ear::is_encrypted(&ok(std::fs::read(&c))));
    ok(tools::open(&c, Some("first key")));
    // Change: the new key opens it, the old one no longer does.
    let re = dir.join("re.fmp12");
    let second = tools::NewKey {
        passcode: "second key".into(),
        shared_id: "shared".into(),
        hint: String::new(),
    };
    assert!(tools::enable_encryption(&enc, &admin(), None, &second, &re, false).is_err());
    ok(tools::enable_encryption(
        &enc,
        &admin(),
        Some("first key"),
        &second,
        &re,
        false,
    ));
    assert!(tools::open(&re, Some("first key")).is_err());
    ok(tools::open(&re, Some("second key")));
    // Remove.
    let plain = dir.join("plain.fmp12");
    assert!(tools::remove_encryption(&re, &admin(), Some("first key"), &plain, false).is_err());
    ok(tools::remove_encryption(
        &re,
        &admin(),
        Some("second key"),
        &plain,
        false,
    ));
    let bytes = ok(std::fs::read(&plain));
    assert!(!fmstore::ear::is_encrypted(&bytes));
    assert!(basecraft_server::backup::verify(&bytes));
    assert!(tools::remove_encryption(&plain, &admin(), None, &dir.join("x.fmp12"), false).is_err());
    // Consistency check and recovery of an encrypted file.
    assert!(ok(tools::check(&re, Some("second key"))).ok());
    let rec = dir.join("rec.fmp12");
    ok(tools::recover(
        &re,
        Some("second key"),
        &fmstore::recover::Options::default(),
        &rec,
        false,
    ));
    assert!(fmstore::ear::is_encrypted(&ok(std::fs::read(&rec))));
    ok(tools::full_access(
        &ok(tools::open(&rec, Some("second key"))),
        &admin(),
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn account_password() {
    let (dir, _) = common::build("tool-pw");
    let src = dir.join("Test.fmp12");
    ok(tools::change_account_password(
        &src,
        &admin(),
        None,
        "USER",
        "new pass",
    ));
    let f = ok(tools::open(&src, None));
    let sec = ok(fmp12::security::Security::load(&f));
    assert!(sec.login("user", "test123").is_err());
    ok(sec.login("user", "new pass"));
    assert!(tools::change_account_password(&src, &admin(), None, "ghost", "x").is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn recover_and_check() {
    let (dir, _) = common::build("tool-recover");
    let src = dir.join("Test.fmp12");
    assert!(ok(tools::check(&src, None)).ok());
    let out = ok(run(&format!(
        "--recover|{}|-g|rebuild|-i|later",
        src.display()
    )));
    let rec = dir.join("Test Recovered.fmp12");
    assert!(out.starts_with(&rec.display().to_string()));
    assert_eq!(table_data(&rec, None), table_data(&src, None));
    assert!(run(&format!("--recover|{}|-g|bad|-f", src.display())).is_err());
    // A damaged page fails the check.
    let mut bytes = ok(std::fs::read(&src));
    let n = bytes.len();
    bytes[n - 4096..n - 2048].fill(0xAA);
    let bad = dir.join("Bad.fmp12");
    ok(std::fs::write(&bad, bytes));
    assert!(!ok(tools::check(&bad, None)).ok());
    assert!(run(&format!("--checkConsistency|{}", bad.display())).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn xml_and_sizes() {
    let (dir, _) = common::build("tool-xml");
    let src = dir.join("Test.fmp12");
    let xml = dir.join("Test.xml");
    ok(tools::save_as_xml(&src, &admin(), None, false, &xml, false));
    let text = ok(std::fs::read_to_string(&xml));
    assert!(text.contains("FMSaveAsXML") && text.contains("Contacts"));

    let f = ok(tools::open(&src, None));
    let t = ok(tools::sizes(&f));
    let c = t.iter().find(|t| t.name == "Contacts");
    let c = c.unwrap_or_else(|| panic!("no Contacts"));
    let field = |n: &str| {
        c.fields
            .iter()
            .find(|f| f.name == n)
            .cloned()
            .unwrap_or_default()
    };
    // "Ada", "Grace", "Alan": at least one byte per character.
    assert!(field("Name").data >= 12);
    assert!(field("City").index > 0);
    let s = src.display();
    let name = ok(run(&format!(
        "--querySize|{s}|Admin|test123|-tt|Contacts|-tf|Name"
    )));
    assert_eq!(name, field("Name").data.to_string());
    let all = ok(run(&format!("--querySize|{s}|Admin|test123|-su|kb")));
    assert!(all.contains('.'));
    let rows = ok(run(&format!(
        "--sortBySize|{s}|Admin|test123|-tt|Contacts|-cf|-qu|2"
    )));
    let lines: Vec<&str> = rows.lines().collect();
    assert_eq!(lines.len(), 3, "{rows}");
    assert_eq!(lines[0], "Field,Size (bytes)");
    assert!(run(&format!("--sortBySize|{s}|Admin|test123|-tt|Nope")).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rename_files() {
    use fmstore::occurrences::{SourcePath, add_source, read_sources};
    let (dir, _) = common::build("tool-rename");
    let src = dir.join("Test.fmp12");
    let mut bytes = ok(std::fs::read(&src));
    let who = fmstore::tables::Author {
        user: "Admin",
        account: "Admin",
    };
    ok(add_source(
        &mut bytes,
        "Self",
        &[
            SourcePath::parse("file:Test"),
            SourcePath::parse("file:Other.fmp12"),
        ],
        who,
        fmstore::update::Layout::default(),
    ));
    ok(std::fs::write(&src, bytes));
    let other = dir.join("Other Test.fmp12");
    ok(std::fs::copy(&src, &other));
    let out = dir.join("out");
    let done = ok(tools::rename_files(
        &[src.clone(), other],
        &admin(),
        None,
        "Test",
        "Prod",
        &out,
        false,
    ));
    assert_eq!(done[0], ("Test.fmp12".into(), "Prod.fmp12".into()));
    assert_eq!(done[1].1, "Other Prod.fmp12");
    let renamed = ok(std::fs::read(out.join("Prod.fmp12")));
    let names: Vec<String> = ok(read_sources(&renamed))
        .into_values()
        .flat_map(|s| s.paths)
        .map(|p| p.display())
        .collect();
    assert_eq!(names, ["file:Prod", "file:Other.fmp12"]);
    assert!(basecraft_server::backup::verify(&renamed));
    ok(tools::full_access(
        &ok(tools::open(&out.join("Prod.fmp12"), None)),
        &admin(),
    ));
    // Two files may not get the same name: a1 and a both become a.
    let a = dir.join("a.fmp12");
    let a1 = dir.join("a1.fmp12");
    ok(std::fs::copy(&src, &a));
    ok(std::fs::copy(&src, &a1));
    let before = ok(std::fs::read(&a));
    let r = tools::rename_files(
        &[a1.clone(), a.clone()],
        &admin(),
        None,
        "1",
        "",
        &dir,
        true,
    );
    assert!(r.as_ref().is_err_and(|e| e.contains("two files")), "{r:?}");
    // The same stem in two folders.
    let sub = dir.join("sub");
    ok(std::fs::create_dir_all(&sub));
    ok(std::fs::copy(&src, sub.join("a.fmp12")));
    let r = tools::rename_files(
        &[a.clone(), sub.join("a.fmp12")],
        &admin(),
        None,
        "a",
        "b",
        &out,
        true,
    );
    assert!(r.as_ref().is_err_and(|e| e.contains("two files")), "{r:?}");
    // A target that is another file of the list: ab -> abb, abb -> abbbb.
    let ab = dir.join("ab.fmp12");
    let abb = dir.join("abb.fmp12");
    ok(std::fs::copy(&src, &ab));
    ok(std::fs::copy(&src, &abb));
    let r = tools::rename_files(&[ab, abb], &admin(), None, "b", "bb", &dir, true);
    assert!(
        r.as_ref().is_err_and(|e| e.contains("file of the list")),
        "{r:?}"
    );
    // Nothing was written.
    assert_eq!(ok(std::fs::read(&a)), before);
    assert!(!dir.join("abbbb.fmp12").exists());
    // A regular expression, with a group in the replacement; plain text
    // still matches itself.
    let v = dir.join("Sales 2025 v12.fmp12");
    ok(std::fs::copy(&src, &v));
    let re_out = dir.join("re");
    let done = ok(tools::rename_files(
        std::slice::from_ref(&v),
        &admin(),
        None,
        r"^(\w+) (\d{4}) v\d+$",
        "$1-$2",
        &re_out,
        false,
    ));
    assert_eq!(done[0].1, "Sales-2025.fmp12");
    let done = ok(tools::rename_files(
        std::slice::from_ref(&v),
        &admin(),
        None,
        "[0-9]",
        "#",
        &re_out,
        false,
    ));
    assert_eq!(done[0].1, "Sales #### v##.fmp12");
    // An invalid expression is an error, and nothing is written.
    let r = tools::rename_files(&[v], &admin(), None, "(unclosed", "x", &re_out, true);
    assert!(r.as_ref().is_err_and(|e| e.contains("-regex")), "{r:?}");
    assert_eq!(ok(std::fs::read_dir(&re_out)).count(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The command line: password from standard input, exit codes.
#[test]
fn command_line() {
    let (dir, _) = common::build("tool-cli");
    let src = dir.join("Test.fmp12");
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_basecraft-server"));
    let tool = |args: &[&str], stdin: &str| {
        let mut c = ok(Command::new(&exe)
            .arg("tool")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn());
        if let Some(mut i) = c.stdin.take() {
            ok(i.write_all(stdin.as_bytes()));
        }
        ok(c.wait_with_output())
    };
    let s = src.to_string_lossy();
    let cl = dir.join("cl.fmp12");
    let cl = cl.to_string_lossy();
    let out = tool(&["--clone", &s, "Admin", "-", "-t", &cl], "test123\n");
    assert!(out.status.success(), "{out:?}");
    let out = tool(&["--clone", &s, "Admin", "-", "-t", &cl, "-f"], "nope\n");
    assert_eq!(out.status.code(), Some(1));
    // The password is never printed.
    let all = [out.stdout, out.stderr].concat();
    assert!(!String::from_utf8_lossy(&all).contains("nope"));
    // Secrets given as - are read in command-line order.
    let enc = dir.join("enc.fmp12");
    let enc = enc.to_string_lossy();
    let out = tool(
        &[
            "--enableEncryption",
            &s,
            "Admin",
            "-",
            "-s",
            "id",
            "-p",
            "-",
            "-t",
            &enc,
        ],
        "test123\nthe key\n",
    );
    assert!(out.status.success(), "{out:?}");
    ok(tools::open(Path::new(&*enc), Some("the key")));
    let cp = dir.join("cp.fmp12");
    let cp = cp.to_string_lossy();
    let out = tool(
        &["--copy", &enc, "Admin", "-", "-e", "-", "-t", &cp],
        "test123\nthe key\n",
    );
    assert!(out.status.success(), "{out:?}");
    assert_eq!(tool(&["--bogus"], "").status.code(), Some(2));
    assert!(tool(&["--help"], "").status.success());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn remove_admin_access_and_reset_uuid() {
    let (dir, _) = common::build("tool-admin");
    let src = dir.join("Test.fmp12");
    let user = Login {
        user: "user".into(),
        password: "test123".into(),
    };
    // A file change needs the full access account and its password.
    let to = dir.join("na.fmp12");
    assert!(tools::remove_admin_access(&src, &user, None, &to, false).is_err());
    assert!(tools::reset_file_uuid(&src, &user, None, &to, false).is_err());
    assert!(!to.exists());

    let gone = ok(tools::remove_admin_access(&src, &admin(), None, &to, false));
    assert_eq!(gone, ["Admin"]);
    let f = ok(tools::open(&to, None));
    assert!(ok(fmstore::accounts::check_tags(f.bytes())).is_empty());
    assert!(tools::full_access(&f, &admin()).is_err());
    let sec = ok(fmp12::security::Security::load(&f));
    assert!(
        !sec.accounts
            .iter()
            .any(|a| sec.set(a.privilege_set).is_some_and(|s| s.full_access()))
    );
    // The others still log in; the records are there.
    ok(sec.login("user", "test123"));
    assert_eq!(table_data(&to, None), table_data(&src, None));
    assert!(basecraft_server::backup::verify(&ok(std::fs::read(&to))));
    // The source keeps its full access account.
    ok(tools::full_access(&ok(tools::open(&src, None)), &admin()));
    // Nothing left with full access to remove again: refused, since the
    // tool needs a full access login.
    assert!(tools::remove_admin_access(&to, &admin(), None, &dir.join("x.fmp12"), false).is_err());

    // A new UUID; accounts, passwords and records unchanged.
    let old = ok(tools::file_uuid(&ok(std::fs::read(&src))));
    let out = ok(run(&format!(
        "--resetFileUUID|{}|Admin|test123",
        src.display()
    )));
    let to = dir.join("Test New UUID.fmp12");
    assert!(out.starts_with(&to.display().to_string()), "{out}");
    let f = ok(tools::open(&to, None));
    let new = ok(tools::file_uuid(f.bytes()));
    assert_ne!(old, new);
    assert!(out.ends_with(&new), "{out}");
    assert_eq!((new.len(), &new[14..15]), (36, "4"));
    assert!(ok(fmstore::accounts::check_tags(f.bytes())).is_empty());
    ok(tools::full_access(&f, &admin()));
    let sec = ok(fmp12::security::Security::load(&f));
    ok(sec.login("user", "test123"));
    assert!(sec.login("user", "nope").is_err());
    assert_eq!(table_data(&to, None), table_data(&src, None));
    assert!(basecraft_server::backup::verify(&ok(std::fs::read(&to))));
    assert_eq!(ok(tools::file_uuid(&ok(std::fs::read(&src)))), old);

    // Kiosk mode: refused, nothing written.
    assert!(run(&format!("--enableKiosk|{}|Admin|test123", src.display())).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn upload_to_the_local_server() {
    use std::sync::Arc;
    let (dir, _) = common::build("tool-upload");
    let db = dir.join("db");
    ok(std::fs::create_dir_all(&db));
    let host = Arc::new(ok(basecraft_server::hosting::Host::open_dir(
        &db,
        basecraft_server::random_u64,
    )));
    let acct = dir.join("admin.json");
    // A test password made up here, never logged.
    ok(basecraft_server::admin::Account::save(
        &acct,
        "admin",
        "tool upload pass",
        1000,
    ));
    let mut c = basecraft_server::Config::new("up".into(), host);
    c.admin = Some(ok(basecraft_server::admin::Account::load(&acct)));
    let c = Arc::new(c);
    let l = ok(std::net::TcpListener::bind("127.0.0.1:0"));
    let port = ok(l.local_addr()).port();
    let (cert, _) = ok(basecraft_server::tls::self_signed(vec!["localhost".into()]));
    std::thread::spawn(move || basecraft_server::http::serve(l, Arc::new(cert), c));
    let src = dir.join("Test.fmp12");
    let cmd = |host: &str, pw: &str| {
        format!(
            "--uploadDatabases|{host}|admin|{pw}|-sl|{}|-port|{port}",
            src.display()
        )
    };
    assert!(run(&cmd("localhost", "wrong")).is_err_and(|e| e.contains("212")));
    assert!(run(&cmd("example.com", "tool upload pass")).is_err());
    assert_eq!(
        ok(run(&cmd("localhost", "tool upload pass"))),
        "Test.fmp12 uploaded"
    );
    assert_eq!(
        ok(std::fs::read(db.join("Test.fmp12"))),
        ok(std::fs::read(&src))
    );
    // Never over an existing file.
    assert!(run(&cmd("127.0.0.1", "tool upload pass")).is_err_and(|e| e.contains("Test.fmp12")));
    let _ = std::fs::remove_dir_all(&dir);
}
