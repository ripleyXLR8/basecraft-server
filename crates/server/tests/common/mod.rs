//! A test file built with BaseCraft: table Contacts (Id serial, Name,
//! indexed City), three records, accounts `Admin` (full access) and `user` (data entry),
//! both with password `test123` and the `fmapp` extended privilege, and
//! `nofmapp` (full access, no `fmapp`); for SEC-01, `off` (inactive), `chg`
//! (must change its password) and `idle` (set "Idle": data entry, with
//! "Disconnect user from server when idle"), `view` (set "View": records
//! view only, no layout or script) and `nocity` (set "No city": City view
//! only), all with `fmapp`.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use fmp12::schema::DataType;
use fmp12::schema_edit::{Editor, FieldSpec};
use fmp12::security::{self, Account, RecordAccess, Security, TableAccess};

pub struct Fixture {
    pub table: u32,
    pub id: u32,
    pub name: u32,
    pub city: u32,
}

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| panic!("{e:?}"))
}

/// Writes the test file into a new folder; returns the folder.
pub fn build(tag: &str) -> (PathBuf, Fixture) {
    let dir = std::env::temp_dir().join(format!("bcsrv-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    ok(std::fs::create_dir_all(&dir));
    let fx = write(&dir.join("Test.fmp12"));
    (dir, fx)
}

/// `Basic <base64 of user:password>`.
pub fn basic(user: &str, password: &str) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let b = format!("{user}:{password}").into_bytes();
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = c
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, x)| n | (u32::from(*x) << (16 - 8 * i)));
        for i in 0..4 {
            out.push(if i <= c.len() {
                A[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    format!("Basic {out}")
}

/// The file at `path`, encrypted with `password` (SEC-04).
pub fn encrypt(path: &Path, password: &str) {
    let mut f = ok(fmp12::File::open(path));
    f.set_encryption(Some(ok(fmp12::new_encryption(
        password,
        "the usual",
        "id-1",
    ))));
    let bytes = ok(f.to_disk(f.bytes().to_vec()));
    ok(std::fs::write(path, bytes));
}

fn write(path: &Path) -> Fixture {
    let file = ok(fmp12::File::from_bytes(ok(fmp12::schema_edit::new_file(
        "Contacts",
    ))));
    let mut ed = ok(Editor::open(&file));
    let table = ed
        .table_id("Contacts")
        .unwrap_or_else(|| panic!("no table"));
    let mut serial = FieldSpec::new("Id", DataType::Number);
    serial.auto_enter.serial = Some("4".into());
    let id = ok(ed.add_field(table, &serial));
    let name = ok(ed.add_field(table, &FieldSpec::new("Name", DataType::Text)));
    let mut indexed = FieldSpec::new("City", DataType::Text);
    indexed.storage.indexing = fmp12::schema::Indexing::All;
    let city = ok(ed.add_field(table, &indexed));
    let file = ok(ed.finish().and_then(fmp12::File::from_bytes));

    let rows = [
        ("1", "Ada", "London"),
        ("2", "Grace", "Arlington"),
        ("3", "Alan", "Wilmslow"),
    ];
    let records: BTreeMap<u32, BTreeMap<u32, String>> = rows
        .iter()
        .enumerate()
        .map(|(i, (n, who, town))| {
            let v = [(id, *n), (name, *who), (city, *town)];
            (
                i as u32 + 1,
                v.iter().map(|(f, s)| (*f, s.to_string())).collect(),
            )
        })
        .collect();
    let file = ok(fmp12::File::from_bytes(ok(fmp12::save::save_records(
        &file,
        &BTreeMap::from([(table, records)]),
    ))));

    let sec = ok(Security::load(&file));
    let admin = ok(sec.login("Admin", ""));
    let mut new = sec.clone();
    let full = admin.privileges().id;
    let entry = sec
        .sets
        .iter()
        .find(|s| s.id != full && !s.full_access())
        .map_or(full, |s| s.id);
    for a in new.accounts.iter_mut().filter(|a| a.name == "Admin") {
        a.set_password("test123");
    }
    new.add_account(Account::new("user", "test123", entry));
    new.add_account(Account::new("nofmapp", "test123", full));
    // `fmapp` for both sets; `nofmapp` gets a set of its own without it.
    let mut bare = sec.set(full).cloned().unwrap_or_default();
    bare.name = "No network".into();
    let bare = new.add_set(bare);
    for a in new.accounts.iter_mut().filter(|a| a.name == "nofmapp") {
        a.privilege_set = bare;
    }
    let mut off = Account::new("off", "test123", entry);
    off.active = false;
    new.add_account(off);
    let mut chg = Account::new("chg", "test123", entry);
    chg.must_change = true;
    new.add_account(chg);
    let mut idle = sec.set(entry).cloned().unwrap_or_default();
    idle.name = "Idle".into();
    idle.set_flag(security::flag::NO_IDLE_DISCONNECT, false);
    let idle = new.add_set(idle);
    new.add_account(Account::new("idle", "test123", idle));
    let mut view = sec.set(entry).cloned().unwrap_or_default();
    view.name = "View".into();
    view.records = Some(RecordAccess::VIEW);
    view.tables.clear();
    view.items.clear();
    for cat in [security::LAYOUTS, security::SCRIPTS] {
        view.set_item(cat, None, security::NO_ACCESS, security::NO_ACCESS);
    }
    let view = new.add_set(view);
    new.add_account(Account::new("view", "test123", view));
    let mut nocity = sec.set(entry).cloned().unwrap_or_default();
    nocity.name = "No city".into();
    nocity.tables = BTreeMap::from([(
        table,
        TableAccess {
            access: RecordAccess::ALL,
            fields: BTreeMap::from([(city, security::VIEW_ONLY)]),
            limits: Default::default(),
        },
    )]);
    let nocity = new.add_set(nocity);
    new.add_account(Account::new("nocity", "test123", nocity));
    for x in new.extended.iter_mut() {
        if x.keyword == "fmapp" {
            x.sets.extend([full, entry, idle, view, nocity]);
        } else {
            x.sets.remove(&bare);
        }
    }
    for x in new.extended.iter_mut().filter(|x| x.keyword == "fmapp") {
        x.sets.remove(&bare);
    }
    ok(std::fs::write(
        path,
        ok(security::save(&file, &admin, &new)),
    ));
    Fixture {
        table,
        id,
        name,
        city,
    }
}
