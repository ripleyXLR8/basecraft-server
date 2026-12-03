//! `Perform` commands (docs/protocol/commands.md): one handler per opcode,
//! each popping its arguments and returning the reply stack.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use fmp12::Chunk;
use fmp12::security::LoginError;
use fmp12::write::{Entry, Item};

use crate::auth;
use crate::hosting::{FileState, Host, Hosted};
use crate::notify::{self, Outbox};
use crate::stack::{self, Header, Key, Pop, Push, show};
use crate::store::{self, Change, Found};

/// FileMaker error codes used in replies.
pub mod err {
    pub const UNAVAILABLE: u16 = 3;
    pub const NO_PRIVILEGE: u16 = 9;
    pub const NEEDS_CREDENTIALS: u16 = 18;
    pub const INVALID_LOGIN: u16 = 212;
    /// A lock held by another session ("record in use").
    pub const LOCK_CONFLICT: u16 = 8003;
    pub const FILE_LOCKED: u16 = 300;
    pub const NO_FILE: u16 = 802;
}

/// What one TCP connection holds.
pub struct Session {
    /// Lock owner id, unique per connection.
    pub owner: u64,
    /// The connection salt sent in `Connect` (authentication.md §1).
    pub salt: [u8; 16],
    /// The TCP connection this session currently writes to.
    pub outbox: Arc<Outbox>,
    open: BTreeMap<u32, Open>,
}

#[derive(Default)]
struct Open {
    login: Option<fmp12::security::Session>,
    /// `UPLOAD_LIST_TO_TEMP` entries (absolute paths) until the commit.
    uploads: Vec<Entry>,
    /// Keys replaced by `UPLOAD_TO_HOST` since their lock: notified at UNLOCK.
    uploaded: Vec<Key>,
    /// A structure item was notified; `[8]` is notified when it is unlocked.
    schema: bool,
}

static OWNERS: AtomicU64 = AtomicU64::new(1);

impl Session {
    pub fn new(salt: [u8; 16]) -> Self {
        Session {
            owner: OWNERS.fetch_add(1, Ordering::Relaxed),
            salt,
            outbox: Arc::default(),
            open: BTreeMap::new(),
        }
    }

    /// The TCP connection is lost: its locks go and uploads not committed
    /// are dropped; logins and subscriptions stay for a reconnection.
    pub fn park(&mut self, host: &Host) {
        for f in &host.files {
            if let Ok(mut s) = f.store.lock() {
                s.locks.retain(|_, (o, _)| *o != self.owner);
            }
        }
        for o in self.open.values_mut() {
            o.uploads.clear();
            o.uploaded.clear();
        }
        self.outbox.detach();
    }

    /// Ends the session.
    pub fn close(&mut self, host: &Host) {
        self.park(host);
        if let Ok(mut subs) = host.subs.lock() {
            subs.retain(|s| s.owner != self.owner);
        }
        if let Ok(mut u) = host.users.lock() {
            u.remove(&self.owner);
        }
        self.open.clear();
    }

    fn logged_in(&self, file: u32) -> bool {
        self.open.get(&file).is_some_and(|o| o.login.is_some())
    }
}

/// The error-information block left in upload and commit replies
/// (commands.md §1.3) followed by its trailing octet.
const DONE: [u8; 23] = {
    let mut b = [0u8; 23];
    b[20] = 0xff;
    b[21] = 0xff;
    b
};

fn has_fmapp(s: &fmp12::security::Session) -> bool {
    s.extended().iter().any(|k| k.eq_ignore_ascii_case("fmapp"))
}

fn code(e: u16) -> Vec<u8> {
    e.to_be_bytes().to_vec()
}

/// Runs one command frame; returns the reply octets.
pub fn perform(host: &Host, s: &mut Session, server: &str, peer: &str, cmd: &[u8]) -> Vec<u8> {
    let Some(h) = stack::header(cmd) else {
        return code(err::UNAVAILABLE);
    };
    let mut p = Pop::new(&cmd[stack::HEADER_LEN..]);
    let file = host.by_id(h.file);
    let out = match (h.opcode, file) {
        (0x4D, _) => Some(file_list(host, s, server, &mut p)),
        (0x4E, _) => open_file(host, s, server, &mut p),
        (0x50, Some(f)) => login(host, f, s, &mut p),
        (0x3F, Some(f)) => request_notification(host, f, s, &h, &mut p),
        (0x5A | 0x0F, Some(f)) => download(f, s, &h, &mut p),
        (0x52, _) => Some(timestamp()),
        // Not seen in a capture: the layouts are guesses (logged).
        (0x53, Some(f)) => {
            let size = f.store.lock().map_or(0, |st| st.file_size());
            Some(Push::default().u64(size).u16(0).done())
        }
        (0x54, _) => Some(Push::default().u32(0).u16(0).done()),
        (0x66, _) => Some(code(0)),
        (0x3E | 0x41 | 0x42, Some(f)) => {
            unlock(host, f, s, h.opcode, &mut p);
            Some(cmd[..stack::HEADER_LEN].to_vec())
        }
        (0x51, Some(f)) => {
            unlock(host, f, s, 0x41, &mut p);
            s.open.remove(&f.id);
            Some(code(0))
        }
        (op, Some(f)) if s.logged_in(f.id) => match op {
            0x5C => download_list(f, &mut p),
            0x56 => query(f, &mut p),
            0x59 => Some(
                Push::default()
                    .raw(&[0x80, 0x40])
                    .u32(2)
                    .raw(&[0; 19])
                    .done(),
            ),
            0x3C | 0x3D => lock(host, f, s, op, &mut p),
            0x0E => upload_temp(s, &h, &mut p),
            0x0D | 0x5B => upload(f, s, &h, &mut p),
            0x46 => commit(host, f, s, &h, &mut p),
            0x67 => Some(Push::default().u32(0x15).done()),
            0x47 => create_record(f, &mut p),
            0x48 => next_serial(f, &mut p),
            _ => None,
        },
        (_, Some(_)) => {
            eprintln!("{peer} command {:#04x} refused: not logged in", h.opcode);
            return code(err::NO_PRIVILEGE);
        }
        _ => None,
    };
    out.unwrap_or_else(|| {
        eprintln!(
            "{peer} command {:#04x} not handled (file {}, stack {} octets)",
            h.opcode,
            h.file,
            cmd.len() - stack::HEADER_LEN
        );
        code(err::UNAVAILABLE)
    })
}

/// `0x4D` (authentication.md §3.1, commands.md §3).
fn file_list(host: &Host, s: &Session, server: &str, p: &mut Pop) -> Vec<u8> {
    let refuse = |e: u16| {
        Push::default()
            .data(&[0x80, 0x40])
            .raw(&[0; 21])
            .text(server)
            .u16(e)
            .done()
    };
    let creds = (|| {
        p.u16()?;
        p.u16()?;
        p.text_raw()?;
        let account = p.text_raw()?;
        if account.is_empty() {
            return None;
        }
        let password = p.text_raw()?;
        let r = |b| auth::recover(b, &auth::HOST_KEY, &s.salt);
        Some((r(account), r(password)))
    })();
    let Some((account, password)) = creds else {
        return refuse(err::NEEDS_CREDENTIALS);
    };
    let mut listed = Vec::new();
    let mut bad_password = false;
    for f in host.files.iter().filter(|f| f.state() != FileState::Closed) {
        let Ok(st) = f.store.lock() else { continue };
        match st.security.login(&account, &password) {
            Ok(sess) if has_fmapp(&sess) => listed.push((f, st.value(&[vec![2]], 24))),
            Err(LoginError::Invalid) if st.security.account_named(&account).is_some() => {
                bad_password = true
            }
            _ => {}
        }
    }
    eprintln!("  file list: {} file(s) for this account", listed.len());
    if listed.is_empty() {
        return refuse(if bad_password {
            err::INVALID_LOGIN
        } else {
            err::NO_PRIVILEGE
        });
    }
    let kv = |key, data: &[u8]| {
        fmp12::write::encode(&Item::Kv {
            key,
            data: data.to_vec(),
        })
    };
    let mut b = vec![0x80];
    for (i, (f, info)) in listed.iter().enumerate() {
        store::push_code(&fmp12::save::path_elem(i as u32 + 1), &mut b);
        b.push(0x80);
        b.extend(kv(1, &f.id.to_be_bytes()));
        // ponytail: the folder is not sent; FileMaker Server sends its
        // database folder here, shown nowhere in the Hosts dialog.
        let folder = "/";
        let t = fmp12::save::encode_text(folder);
        let sizes = [
            (t.len() as u32).to_be_bytes(),
            (folder.chars().count() as u32).to_be_bytes(),
        ];
        b.extend([0x20, 0x07, 0x80]);
        b.extend(kv(0, &sizes.concat()));
        b.extend(kv(1, &t));
        b.push(0x40);
        b.extend(kv(16, &fmp12::save::encode_text(&f.name)));
        b.extend([0x28, 0x18, 0x18, 0x80]);
        if let Some(info) = info {
            b.extend(kv(24, info));
        }
        b.extend([0x40, 0x40]);
    }
    b.push(0x40);
    Push::default()
        .data(&b)
        .raw(&[0; 20])
        .u8(1)
        .text(server)
        .u16(0)
        .done()
}

/// `0x4E` (commands.md §3).
fn open_file(host: &Host, s: &mut Session, server: &str, p: &mut Pop) -> Option<Vec<u8>> {
    p.u16()?;
    p.text_raw()?;
    let name = p.text()?;
    let f = host
        .by_name(&name)
        .filter(|f| f.state() != FileState::Closed);
    let Some(f) = f else {
        eprintln!("  open {name:?}: no such hosted file");
        return Some(Push::default().text(server).u16(err::NO_FILE).done());
    };
    eprintln!("  open {name:?} -> file id {}", f.id);
    s.open.insert(f.id, Open::default());
    Some(
        Push::default()
            .u64(f.ident)
            .u32(0x00a1_0000)
            .u32(0)
            .u8(0)
            .u16(9)
            .u32(f.id)
            .u8(0)
            .u32(f.open_value)
            .text(server)
            .u16(0)
            .done(),
    )
}

/// `0x50` (authentication.md §3.2).
fn login(host: &Host, f: &Hosted, s: &mut Session, p: &mut Pop) -> Option<Vec<u8>> {
    let refuse = |e: u16| Some(Push::default().u16(9).u8(0).u16(e).done());
    if !s.open.contains_key(&f.id) {
        return refuse(err::INVALID_LOGIN);
    }
    let st = f.store.lock().ok()?;
    let key = auth::login_key(f.open_value, st.file_value, &s.salt);
    let creds = (|| {
        p.u32()?;
        p.u8()?;
        // The client's user name, then its file path, language, printer
        // and version (commands.md `0x50`).
        let user = p.text()?;
        for _ in 0..4 {
            p.text_raw()?;
        }
        let a = p.text_raw()?;
        let pw = p.text_raw()?;
        let r = |b| auth::recover(b, &key, &s.salt);
        Some((user, r(a), r(pw)))
    })();
    let Some((user, account, password)) = creds else {
        return refuse(err::INVALID_LOGIN);
    };
    // ponytail: no lock-out after repeated failures (authentication.md §4.3 step 5).
    let result = st.security.login(&account, &password);
    drop(st);
    let open = s.open.entry(f.id).or_default();
    match result {
        Ok(sess) if has_fmapp(&sess) => {
            let set = sess.privileges().id;
            eprintln!("  login to {:?} ok, privilege set {set}", f.name);
            open.login = Some(sess);
            if let Ok(mut u) = host.users.lock() {
                u.insert(s.owner, format!("{user} ({account})"));
            }
            // Observed: 2 for set 1 ([Full Access]), 3 for set 2.
            let tag = set.wrapping_add(1) as u8;
            Some(Push::default().u16(9).u8(1).u8(tag).u8(2).u16(0).done())
        }
        Ok(_) => {
            eprintln!("  login to {:?} refused: no fmapp", f.name);
            refuse(err::NO_PRIVILEGE)
        }
        Err(LoginError::MustChange) => {
            eprintln!("  login to {:?}: password must change", f.name);
            Some(Push::default().u16(9).u8(1).u8(0).u8(2).u16(211).done())
        }
        Err(e) => {
            eprintln!("  login to {:?} refused ({})", f.name, e.code());
            refuse(e.code() as u16)
        }
    }
}

/// `0x5A` / `0x0F`. Before a login only the file information `[2]` and
/// `[23].[1].[1]` are served (what FileMaker Pro reads to log in).
fn download(f: &Hosted, s: &Session, h: &Header, p: &mut Pop) -> Option<Vec<u8>> {
    let key = p.key()?;
    let public = key == [vec![2]] || key == [vec![23], vec![1], vec![1]];
    let found = if s.logged_in(h.file) || public {
        f.store.lock().ok()?.download(&key)
    } else {
        Found::Missing
    };
    let mut r = Push::default();
    match &found {
        Found::Node(b) => r.data(b).raw(&[0; 21]).u8(2).u16(0),
        Found::Value(v) => r.raw(&DONE).data(v).u8(1).u16(0),
        Found::Missing => r.raw(&DONE[..22]).raw(&[0; 6]),
    };
    let size = match &found {
        Found::Node(b) | Found::Value(b) => b.len(),
        Found::Missing => 0,
    };
    eprintln!("  download {} -> {size} octets", show(&key));
    Some(r.done())
}

/// `0x5C`: records of a node, by id.
fn download_list(f: &Hosted, p: &mut Pop) -> Option<Vec<u8>> {
    p.u8()?;
    let base = p.key()?;
    p.u8()?;
    let list = p.block()?;
    let ids: BTreeSet<u32> = fmp12::chunk::parse(list)
        .ok()?
        .iter()
        .flat_map(fmp12::save::read_id_set)
        .collect();
    let b = f.store.lock().ok()?.download_list(&base, &ids);
    eprintln!(
        "  download list {} {ids:?} -> {} octets",
        show(&base),
        b.len()
    );
    Some(Push::default().data(&b).raw(&[0; 21]).done())
}

/// `0x56`: a query program (find.md); the reply is its node `[3]`.
fn query(f: &Hosted, p: &mut Pop) -> Option<Vec<u8>> {
    p.u8()?;
    let program = store::parse_stream(&[], p.block()?).ok()?;
    let b = f.store.lock().ok()?.query(&program);
    eprintln!("  query -> {b:02x?}");
    Some(Push::default().data(&b).raw(&[0; 19]).done())
}

/// `0x52`: a length-prefixed timestamp key (UTC), its size on top.
fn timestamp() -> Vec<u8> {
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_micros() as i128);
    // Microseconds from 0001-01-01 to 1970-01-01.
    let whole = unix - unix % 1_000_000;
    let k = fmstore::index::timestamp_key(whole + 62_135_596_800_000_000);
    Push::default()
        .u8(k.len() as u8)
        .raw(&k)
        .u8(k.len() as u8 + 1)
        .done()
}

/// `0x3C` LOCK and `0x3D` LOCK_UPGRADE on one key.
// ponytail: locks conflict on the exact key only (no intent locks on
// ancestors); the refusal's layout beyond its error code is unverified.
fn lock(host: &Host, f: &Hosted, s: &Session, op: u8, p: &mut Pop) -> Option<Vec<u8>> {
    let mut ty = p.u16()?;
    if op == 0x3D {
        ty = p.u16()?;
    }
    p.u32()?;
    p.u32()?;
    if op == 0x3C {
        p.u32()?;
    }
    let key = p.key()?;
    let record = p.u8().unwrap_or(0) == 1;
    let mut st = f.store.lock().ok()?;
    if f.state() == FileState::Paused && ty >= 9 {
        return Some(code(err::FILE_LOCKED));
    }
    if let Some((o, t)) = st.locks.get(&key)
        && *o != s.owner
        && (ty >= 9 || *t >= 9)
    {
        let holder = host.users.lock().ok().and_then(|u| u.get(o).cloned());
        let holder = holder.unwrap_or_default();
        eprintln!("  lock {} type {ty}: held by {holder:?}", show(&key));
        // commands.md `0x3C`: FileMaker Pro names the holder in its message.
        return Some(
            Push::default()
                .u8(0)
                .text(&holder)
                .u16(err::LOCK_CONFLICT)
                .done(),
        );
    }
    st.locks.insert(key.clone(), (s.owner, ty));
    eprintln!("  lock {} type {ty}", show(&key));
    if op == 0x3D || !record {
        return Some(code(0));
    }
    // An item lock also returns the item's modification count (key 252)
    // when it exists.
    if !st.entries.iter().any(|e| e.path.starts_with(&key)) {
        return Some(vec![0; 3]);
    }
    let count = st
        .value(&key, 252)
        .and_then(|v| fmp12::save::read_len_int(&v))
        .unwrap_or(0);
    Some(
        Push::default()
            .raw(&fmp12::save::len_int(count))
            .u8(2)
            .u16(0)
            .done(),
    )
}

/// `0x3E` UNLOCK (one key, or all of the file's when the key is empty),
/// `0x41` KILL_ALL_LOCKS, `0x42` LOCK_FINISHED.
fn unlock(host: &Host, f: &Hosted, s: &mut Session, op: u8, p: &mut Pop) {
    let key = (|| {
        p.u16()?;
        p.u32()?;
        p.u32()?;
        p.key()
    })();
    let Ok(mut st) = f.store.lock() else { return };
    match (op, key) {
        (0x42, _) => {}
        (0x3E, Some(k)) if !k.is_empty() => {
            if st.locks.get(&k).is_some_and(|(o, _)| *o == s.owner) {
                st.locks.remove(&k);
            }
            drop(st);
            notify_unlock(host, f, s, &k);
        }
        _ => st.locks.retain(|_, (o, _)| *o != s.owner),
    }
}

/// `0x0E`: entries kept for the session until `COMMIT_RECORDS`.
fn upload_temp(s: &mut Session, h: &Header, p: &mut Pop) -> Option<Vec<u8>> {
    let key = p.key()?;
    p.u32()?;
    let new = store::parse_stream(&key, p.block()?).ok()?;
    let open = s.open.get_mut(&h.file)?;
    let records: BTreeSet<Key> = new
        .iter()
        .filter_map(|e| e.path.get(..=key.len()).map(<[_]>::to_vec))
        .collect();
    open.uploads
        .retain(|e| !records.iter().any(|r| e.path.starts_with(r)));
    eprintln!("  upload {} entries under {}", new.len(), show(&key));
    open.uploads.extend(new);
    Some(DONE.to_vec())
}

/// `0x0D` / `0x5B`: replaces the sub-tree at the key and saves (structure
/// changes; full access only).
fn upload(f: &Hosted, s: &mut Session, h: &Header, p: &mut Pop) -> Option<Vec<u8>> {
    let full = s
        .open
        .get(&h.file)
        .and_then(|o| o.login.as_ref())
        .is_some_and(|l| l.full_access());
    if !full {
        return Some(code(err::NO_PRIVILEGE));
    }
    let key = p.key()?;
    p.u32()?;
    let new = store::parse_stream(&key, p.block()?).ok()?;
    let mut st = f.store.lock().ok()?;
    if let Err(e) = st.replace(&key, new) {
        eprintln!("  upload to {} refused: {e}", show(&key));
        return Some(code(err::FILE_LOCKED));
    }
    eprintln!("  saved {}", show(&key));
    drop(st);
    if let Some(o) = s.open.get_mut(&h.file) {
        o.uploaded.push(key);
    }
    Some(DONE.to_vec())
}

/// `0x46`: the changed records, as `[T].[5]` key R = 1 (new) or 3
/// (deleted), or `[T].[5].[R]` with the set of changed fields.
fn commit(host: &Host, f: &Hosted, s: &mut Session, h: &Header, p: &mut Pop) -> Option<Vec<u8>> {
    p.u32()?;
    p.u16()?;
    let list = store::parse_stream(&[], p.block()?).ok()?;
    let mut changes = Vec::new();
    let mut codes = Vec::new();
    for e in &list {
        let int = |i: usize| e.path.get(i).and_then(|c| fmp12::path_int(c));
        if int(1) != Some(5) || e.item == [0x80] {
            continue;
        }
        let item = fmp12::chunk::parse(&e.item).ok()?;
        let table = e.path[0].clone();
        match (e.path.len(), item.first()) {
            (2, Some(Chunk::Kv { key, data })) => {
                let delete = *data == [3];
                codes.push(if delete {
                    notify::RECORD_DELETE
                } else {
                    notify::RECORD_NEW
                });
                changes.push(Change {
                    table,
                    record: *key,
                    delete,
                })
            }
            (3, Some(_)) => {
                codes.push(notify::RECORD_EDIT);
                changes.push(Change {
                    table,
                    record: int(2)?,
                    delete: false,
                })
            }
            _ => {}
        }
    }
    if f.state() == FileState::Paused {
        eprintln!("  commit refused: file paused");
        return Some(code(err::FILE_LOCKED));
    }
    let open = s.open.get_mut(&h.file)?;
    let mut st = f.store.lock().ok()?;
    let result = st.commit(&open.uploads, &changes);
    let recs: Vec<Key> = changes
        .iter()
        .map(|c| vec![c.table.clone(), vec![5], fmp12::save::path_elem(c.record)])
        .collect();
    open.uploads
        .retain(|e| !recs.iter().any(|r| e.path.starts_with(r)));
    // The commit releases the record locks (commands.md §2).
    st.locks
        .retain(|k, (o, _)| *o != s.owner || !recs.contains(k));
    match result {
        Ok(()) => {
            eprintln!("  commit {changes:?}: saved");
            drop(st);
            for (code, key) in codes.into_iter().zip(&recs) {
                host.notify(f.id, s.owner, |sub| {
                    notify::message(code, sub.session, sub.id, key)
                });
            }
            Some(DONE.to_vec())
        }
        Err(e) => {
            eprintln!("  commit {changes:?} refused: {e}");
            Some(code(err::FILE_LOCKED))
        }
    }
}

/// `0x3F`: the session watches the file; its subscription id is on top
/// (notifications.md §2).
fn request_notification(
    host: &Host,
    f: &Hosted,
    s: &Session,
    h: &Header,
    p: &mut Pop,
) -> Option<Vec<u8>> {
    let id = p.u32()? as i32;
    let mut subs = host.subs.lock().ok()?;
    subs.retain(|x| x.owner != s.owner || x.file != f.id);
    subs.push(notify::Sub {
        file: f.id,
        owner: s.owner,
        session: h.session,
        id,
        outbox: s.outbox.clone(),
    });
    Some(code(0))
}

/// Structure changes are announced when their lock goes: each key replaced
/// under the lock, then `[8]` (notifications.md §3).
fn notify_unlock(host: &Host, f: &Hosted, s: &mut Session, k: &Key) {
    let Some(o) = s.open.get_mut(&f.id) else {
        return;
    };
    let code = if o.uploaded.contains(k) {
        o.uploaded.retain(|u| u != k);
        o.schema = true;
        notify::ITEM
    } else if *k == [vec![8]] && o.schema {
        o.schema = false;
        notify::SCHEMA
    } else {
        return;
    };
    host.notify(f.id, s.owner, |sub| {
        notify::message(code, sub.session, sub.id, k)
    });
}

/// `0x47`: a new record id for a table.
fn create_record(f: &Hosted, p: &mut Pop) -> Option<Vec<u8>> {
    p.u32()?;
    p.u32()?;
    let table = p.key()?.into_iter().next()?;
    let id = f.store.lock().ok()?.new_record_id(&table);
    eprintln!("  new record {id} in {}", show(&[table]));
    Some(
        Push::default()
            .u32(0)
            .key(&[fmp12::save::path_elem(id)])
            .done(),
    )
}

/// `0x48`: the next value of a serial-number field.
fn next_serial(f: &Hosted, p: &mut Pop) -> Option<Vec<u8>> {
    p.u32()?;
    p.u32()?;
    p.u32()?;
    let field = fmp12::path_int(p.key()?.first()?)?;
    let table = p.key()?.into_iter().next()?;
    match f.store.lock().ok()?.next_serial(&table, field) {
        Ok(v) => {
            eprintln!("  serial of field {field}: {v:?}");
            Some(Push::default().u32(0).text(&v).done())
        }
        Err(e) => {
            eprintln!("  serial of field {field}: {e}");
            Some(code(err::UNAVAILABLE))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::tests::{SALT, hex};

    #[path = "../../../tests/common/mod.rs"]
    mod common;

    fn frame(op: u8, file: u32, stack: &[u8]) -> Vec<u8> {
        let mut b = vec![op, 0, 0, 0, 0, 0, 0, 1];
        b.extend(1u32.to_be_bytes());
        b.extend(file.to_be_bytes());
        b.extend(0u32.to_be_bytes());
        b.extend(stack);
        b
    }

    fn protect(text: &str, key: &[u8]) -> Vec<u8> {
        let t = fmp12::save::encode_text(text);
        let ks = auth::keystream(key, &SALT, t.len());
        let mut b: Vec<u8> = t.iter().zip(ks).map(|(a, k)| a ^ k).collect();
        b.extend((t.len() as u32).to_be_bytes());
        b
    }

    struct T {
        host: Host,
        fx: common::Fixture,
        dir: std::path::PathBuf,
    }

    fn setup(tag: &str) -> T {
        let (dir, fx) = common::build(tag);
        let host = Host::open_dir(&dir, || 0x8786_5d2f).unwrap_or_else(|e| panic!("{e}"));
        T { host, fx, dir }
    }

    impl T {
        fn run(&self, s: &mut Session, op: u8, stack: &[u8]) -> Vec<u8> {
            perform(
                &self.host,
                s,
                "test-host",
                "t",
                &frame(op, self.host.files[0].id, stack),
            )
        }

        fn open(&self, s: &mut Session) {
            let mut st = Push::default();
            st.raw(&[0; 12]).text("Test.fmp12").text("host").u16(8);
            let r = self.run(s, 0x4E, &st.done());
            assert_eq!(r[r.len() - 2..], [0, 0]);
        }

        fn login(&self, s: &mut Session, account: &str, pw: &str) -> Vec<u8> {
            let f = &self.host.files[0];
            let fv = f.store.lock().map_or(0, |st| st.file_value);
            let key = auth::login_key(f.open_value, fv, &SALT);
            let mut st = Push::default();
            st.raw(&protect("", &key))
                .raw(&protect(pw, &key))
                .raw(&protect(account, &key));
            for t in [
                "10.0",
                "printer",
                "English",
                "fmnet:/host/Test.fmp12",
                "tester",
            ] {
                st.text(t);
            }
            st.u8(0).u32(1);
            self.run(s, 0x50, &st.done())
        }

        fn table(&self) -> Vec<u8> {
            fmp12::save::path_elem(self.fx.table)
        }

        fn download(&self, s: &mut Session, key: &[Vec<u8>]) -> Vec<u8> {
            let mut st = Push::default();
            st.raw(&DONE[..22]).u8(0).key(key);
            self.run(s, 0x5A, &st.done())
        }
    }

    impl Drop for T {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn file_list() {
        let t = setup("list");
        let mut s = Session::new(SALT);
        // No credentials (first automatic attempt): error 18.
        let r = t.run(&mut s, 0x4D, &hex("00000000000000000000000000000000 0000 0000 ffff 0000000000 3c373b2a2a 00000005 0000 0008"));
        assert_eq!(r[..2], [0x80, 0x40]);
        assert_eq!(r[r.len() - 2..], [0, 18]);
        // Typed account: the payload of a live session (Admin / test123).
        let live = hex(
            "00000000000000000000000000000000 00000000 ffff 000000 849c1016d2 00000005
             96940212933444 00000007 a3951c0fcc 00000005 3c373b2a2a 00000005 0000 0008",
        );
        let r = t.run(&mut s, 0x4D, &live);
        assert_eq!(r[r.len() - 2..], [0, 0]);
        let name = fmp12::save::encode_text("Test.fmp12");
        assert!(r.windows(name.len()).any(|w| w == name));
        let list = |account: &str, pw: &str| {
            let mut st = Push::default();
            st.raw(&DONE[..22]).raw(&[0; 3]);
            st.raw(&protect("fmapp", &auth::HOST_KEY))
                .raw(&protect(pw, &auth::HOST_KEY))
                .raw(&protect(account, &auth::HOST_KEY))
                .text("fmapp")
                .u16(0)
                .u16(8);
            let r = t.run(&mut Session::new(SALT), 0x4D, &st.done());
            u16::from_be_bytes([r[r.len() - 2], r[r.len() - 1]])
        };
        assert_eq!(list("user", "test123"), 0);
        assert_eq!(list("Admin", "wrong1"), 212);
        assert_eq!(list("nofmapp", "test123"), 9);
        assert_eq!(list("nobody", "x"), 9);
    }

    #[test]
    fn open_login_download() {
        let t = setup("login");
        let mut s = Session::new(SALT);
        t.open(&mut s);
        // Before a login, only the file information is served.
        let r = t.download(&mut s, &[vec![2]]);
        assert_eq!((r[0], &r[r.len() - 3..]), (0x80, &[2, 0, 0][..]));
        let rec = vec![t.table(), vec![5], vec![1]];
        assert_eq!(t.download(&mut s, &rec), [&DONE[..22], &[0; 6]].concat());
        assert_eq!(t.run(&mut s, 0x5C, &[0]), code(err::NO_PRIVILEGE));
        // authentication.md §6 replies.
        assert_eq!(t.login(&mut s, "Admin", "wrong1"), hex("0009 00 00d4"));
        assert_eq!(
            t.login(&mut s, "Admin", "test123"),
            hex("0009 01 02 02 0000")
        );
        let r = t.download(&mut s, &rec);
        assert_eq!(r[0], 0x80);
        let ada = fmp12::save::encode_text("Ada");
        assert!(r.windows(3).any(|w| w == ada));
        assert_eq!(r[r.len() - 3..], [2, 0, 0]);
        // A value of a node: `[T]` key 0, the last record id (len-int 3).
        let r = t.download(&mut s, &[t.table(), vec![0]]);
        assert_eq!(r, [&DONE[..], &[1, 3, 0, 0, 0, 2, 1, 0, 0]].concat());
        // A data-entry account logs in too; no `fmapp`, no login.
        let mut u = Session::new(SALT);
        t.open(&mut u);
        assert_eq!(t.login(&mut u, "user", "test123")[..3], [0, 9, 1]);
        let mut n = Session::new(SALT);
        t.open(&mut n);
        assert_eq!(t.login(&mut n, "nofmapp", "test123"), hex("0009 00 0009"));
    }

    #[test]
    fn locks_conflict_across_sessions() {
        let t = setup("locks");
        let mut a = Session::new(SALT);
        let mut b = Session::new(SALT);
        for s in [&mut a, &mut b] {
            t.open(s);
            t.login(s, "Admin", "test123");
        }
        let lock = |s: &mut Session, rec: u8| {
            // commands.md `0x3C`, as sent for a record.
            let mut st = Push::default();
            st.u64(0xab36_2fe6).u32(u32::MAX).u8(1);
            st.key(&[t.table(), vec![5], vec![rec]]);
            let id = t.host.files[0].id;
            st.u32(id).u32(id).u32(3).u16(9);
            t.run(s, 0x3C, &st.done())
        };
        assert_eq!(lock(&mut a, 2), hex("0100 02 0000"));
        // commands.md `0x3C`: u8 0, the holder's "user (account)", 8003.
        let mut busy = Push::default();
        busy.u8(0).text("tester (Admin)").u16(err::LOCK_CONFLICT);
        assert_eq!(lock(&mut b, 2), busy.done());
        assert_eq!(
            busy.u8(0).text(" (Admin)").u16(8003).done(),
            hex("00 7a721b3e37333473 00000008 1f43")
        );
        assert_eq!(lock(&mut b, 3), hex("0100 02 0000"));
        // No such item yet.
        assert_eq!(lock(&mut b, 9), [0, 0, 0]);
        // UNLOCK returns the request header; then b gets the lock.
        let mut st = Push::default();
        st.u64(0).key(&[t.table(), vec![5], vec![2]]);
        st.u32(t.host.files[0].id).u32(4).u16(9);
        let req = st.done();
        let r = t.run(&mut a, 0x3E, &req);
        assert_eq!(r, frame(0x3E, t.host.files[0].id, &[]));
        assert_eq!(lock(&mut b, 2), hex("0100 02 0000"));
        // A closed connection drops its locks.
        b.close(&t.host);
        assert_eq!(lock(&mut a, 3), hex("0100 02 0000"));
    }

    #[test]
    fn edit_create_delete_commit() {
        let t = setup("commit");
        let mut s = Session::new(SALT);
        t.open(&mut s);
        t.login(&mut s, "Admin", "test123");
        let fx = &t.fx;
        let tp = t.table();
        let e = |f: u32, v: &str| {
            fmp12::write::encode(&Item::Kv {
                key: f,
                data: fmp12::save::encode_text(v),
            })
        };
        let upload = |s: &mut Session, rec: u8, values: &[(u32, &str)]| {
            // commands.md `0x0E`: the record's entries under `[T].[5]`.
            let mut b = vec![0x20, rec, 0x80];
            for (f, v) in values {
                b.extend(e(*f, v));
            }
            b.extend([0x02, 0xfc, 0x01, 0x01, 0x40, 0x40]);
            let mut st = Push::default();
            st.data(&b)
                .raw(&[0; 16])
                .u16(0xffff)
                .u32(0x82)
                .key(&[tp.clone(), vec![5]]);
            assert_eq!(t.run(s, 0x0E, &st.done()), DONE);
        };
        let commit = |s: &mut Session, list: &[u8]| {
            let mut b = vec![0x80, 0x28, tp[0], tp[1], 0x80, 0x20, 0x05, 0x80];
            b.extend(list);
            b.extend([0x40, 0x40, 0x40]);
            let mut st = Push::default();
            st.data(&b).raw(&[0; 16]).u16(0xffff).u16(1).u32(3);
            t.run(s, 0x46, &st.done())
        };
        // Edit record 2's City, as in the live session.
        upload(
            &mut s,
            2,
            &[(fx.id, "2"), (fx.name, "Grace"), (fx.city, "Cambridge")],
        );
        let set = fmp12::save::id_set(&[fx.city].into()).unwrap_or_default();
        let mut list = vec![0x20, 0x02, 0x80];
        list.extend(set);
        list.push(0x40);
        assert_eq!(commit(&mut s, &list), DONE);
        // New record: id, serial, upload, commit (`[T].[5]` key R = 1).
        let mut st = Push::default();
        st.key(std::slice::from_ref(&tp)).u32(1).u32(4);
        let r = t.run(&mut s, 0x47, &st.done());
        assert_eq!(r, hex("00000000 01 04 02"));
        let mut st = Push::default();
        st.key(std::slice::from_ref(&tp))
            .key(&[fmp12::save::path_elem(fx.id)])
            .u32(0)
            .u32(1)
            .u32(2);
        let r = t.run(&mut s, 0x48, &st.done());
        assert_eq!(r, Push::default().u32(0).text("4").done());
        upload(
            &mut s,
            4,
            &[(fx.id, "4"), (fx.name, "Barbara"), (fx.city, "Boston")],
        );
        assert_eq!(commit(&mut s, &[0x01, 0x04, 0x01]), DONE);
        // Delete record 1.
        assert_eq!(commit(&mut s, &[0x01, 0x01, 0x03]), DONE);
        // A commit naming a record never uploaded is refused.
        assert_eq!(commit(&mut s, &[0x01, 0x07, 0x01]), code(err::FILE_LOCKED));

        // What is on disk, read back with BaseCraft.
        let f = fmp12::File::open(t.dir.join("Test.fmp12")).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(f.unreached_leaves(), 0);
        let tables = fmp12::schema::tables(&f).unwrap_or_default();
        let table = tables
            .iter()
            .find(|x| x.id == fx.table)
            .unwrap_or_else(|| panic!());
        let recs = fmp12::schema::records(&f, table).unwrap_or_default();
        assert_eq!(recs.keys().copied().collect::<Vec<_>>(), [2, 3, 4]);
        assert_eq!(recs[&2][&fx.city], "Cambridge");
        assert_eq!(recs[&4][&fx.name], "Barbara");
        assert_eq!(table.fields[&fx.id].serial_next, "5");
        assert_eq!(fmp12::save::last_record_id(&f, fx.table).ok(), Some(4));
        // The rebuilt index answers finds (find.md): a word range on
        // City, and a join on City's values as a portal sends it.
        let boston = fmstore::index::index_key(
            "Boston",
            fmstore::index::Lang::English,
            fmstore::index::Sub::Words,
        )
        .unwrap_or_default()
        .remove(0)
        .key;
        let city = fmp12::save::path_elem(fx.city);
        type Step = (u32, Vec<(u32, Vec<u8>)>);
        let q = |s: &mut Session, steps: &[Step], input: &[Entry]| {
            let mut es = vec![Entry {
                path: vec![],
                item: vec![0x80],
            }];
            let mark = |p: Vec<Vec<u8>>| Entry {
                path: p,
                item: vec![0x80],
            };
            es.push(mark(vec![vec![1]]));
            for (n, kvs) in steps {
                let p = vec![vec![1], fmp12::save::path_elem(*n)];
                es.push(mark(p.clone()));
                for (k, v) in kvs {
                    es.push(Entry {
                        path: p.clone(),
                        item: fmp12::write::encode(&Item::Kv {
                            key: *k,
                            data: v.clone(),
                        }),
                    });
                }
            }
            es.extend(input.iter().cloned());
            let b = store::stream(es.iter(), 0);
            let mut st = Push::default();
            st.data(&b).raw(&[0; 16]).u16(0xffff).u8(0);
            let r = t.run(s, 0x56, &st.done());
            let n =
                u32::from_be_bytes(r[r.len() - 23..r.len() - 19].try_into().unwrap_or_default());
            store::parse_stream(&[vec![3]], &r[..n as usize])
                .unwrap_or_default()
                .iter()
                .filter_map(|e| fmp12::chunk::parse(&e.item).ok())
                .flatten()
                .flat_map(|c| fmp12::save::read_id_set(&c))
                .collect::<Vec<u32>>()
        };
        let path = |p: &[u8]| p.iter().flat_map(|c| [1, *c]).collect::<Vec<u8>>();
        let table_kv = (5, [&[tp.len() as u8][..], &tp].concat());
        let step = |op: u8, more: Vec<(u32, Vec<u8>)>| {
            let mut kvs = vec![
                (0, vec![op]),
                (1, path(&[2, 1])),
                (2, path(&[3, 2])),
                table_kv.clone(),
            ];
            kvs.extend(more);
            kvs
        };
        let key = |k: &[u8]| [&[k.len() as u8 + 1, k.len() as u8][..], k].concat();
        let mut finder = vec![2, 0, 1];
        finder.extend(key(&tp));
        finder.extend(key(&city));
        finder.extend([0, 1]);
        finder.extend(key(&boston));
        finder.extend(key(&[&boston[..], &[0xff, 0xfe]].concat()));
        let input = |p: Vec<Vec<u8>>, item: Item| {
            vec![
                Entry {
                    path: vec![vec![2]],
                    item: vec![0x80],
                },
                Entry {
                    path: p.clone(),
                    item: vec![0x80],
                },
                Entry {
                    path: p,
                    item: fmp12::write::encode(&item),
                },
            ]
        };
        let req = vec![vec![2], vec![1]];
        assert_eq!(
            q(
                &mut s,
                &[(1, step(0x0A, vec![]))],
                &input(
                    req.clone(),
                    Item::Kv {
                        key: 1,
                        data: finder
                    }
                )
            ),
            [4]
        );
        // A portal: City = the value index key of "Cambridge".
        let cam = fmstore::index::index_key(
            "Cambridge",
            fmstore::index::Lang::English,
            fmstore::index::Sub::Whole,
        )
        .unwrap_or_default()
        .remove(0)
        .key;
        let mut pred = vec![0];
        pred.extend(key(&city));
        pred.extend(key(&city));
        let mut es = input(
            vec![vec![2], vec![1], vec![1], city.clone()],
            Item::Data(cam),
        );
        es.extend(
            input(vec![vec![2], vec![3]], Item::Kv { key: 1, data: pred })
                .into_iter()
                .skip(1),
        );
        assert_eq!(
            q(&mut s, &[(1, step(0x0C, vec![(3, path(&[2, 3]))]))], &es),
            [2]
        );
    }

    /// Replays QUERY requests captured between FileMaker Pro and FileMaker
    /// Server and compares the replies octet for octet. Runs when
    /// `BASECRAFT_SERVER_REPLAY` names a folder holding the hosted file
    /// (`Test.fmp12`, a copy) and `queries.txt`: per line a label, the
    /// request stack and the reply, in hex; a label starting with `skip`
    /// is reported, not checked. The file's accounts must include
    /// Admin / test123.
    #[test]
    fn replay_captured_queries() {
        let Ok(src) = std::env::var("BASECRAFT_SERVER_REPLAY") else {
            return;
        };
        let src = std::path::Path::new(&src);
        let dir = std::env::temp_dir().join(format!("bcsrv-replay-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        std::fs::copy(src.join("Test.fmp12"), dir.join("Test.fmp12"))
            .unwrap_or_else(|e| panic!("{e}"));
        let host = Host::open_dir(&dir, || 0x8786_5d2f).unwrap_or_else(|e| panic!("{e}"));
        let fx = common::Fixture {
            table: 0,
            id: 0,
            name: 0,
            city: 0,
        };
        let t = T { host, fx, dir };
        let mut s = Session::new(SALT);
        t.open(&mut s);
        assert_eq!(t.login(&mut s, "Admin", "test123")[2], 1);
        let lines = std::fs::read_to_string(src.join("queries.txt")).unwrap_or_default();
        let (mut same, mut bad) = (0, Vec::new());
        for l in lines.lines() {
            let v: Vec<&str> = l.split_whitespace().collect();
            let [label, req, rep] = v[..] else { continue };
            let got = t.run(&mut s, 0x56, &hex(req));
            if got == hex(rep) {
                same += 1;
            } else {
                let tag = if label.starts_with("skip") {
                    "skipped"
                } else {
                    "DIFFERS"
                };
                eprintln!(
                    "{tag} {label}
  host {rep}
  ours {}",
                    got.iter().map(|b| format!("{b:02x}")).collect::<String>()
                );
                if tag == "DIFFERS" {
                    bad.push(label.to_string());
                }
            }
        }
        eprintln!("replay: {same} identical, {} differ", bad.len());
        assert!(bad.is_empty(), "{bad:?}");
    }

    #[test]
    fn small_commands() {
        let t = setup("small");
        let mut s = Session::new(SALT);
        t.open(&mut s);
        assert_eq!(
            t.run(&mut s, 0x3F, &hex("ffffffff 00000001 00000000 06 fffffffd")),
            [0, 0]
        );
        let r = t.run(&mut s, 0x52, &[]);
        assert_eq!((r[0], r.len(), r[9]), (8, 10, 9));
        t.login(&mut s, "Admin", "test123");
        assert_eq!(
            t.run(&mut s, 0x67, &hex("00000006 00000001 00000003")),
            [0, 0, 0, 0x15]
        );
        // Unknown opcode: error 3, nothing else.
        assert_eq!(t.run(&mut s, 0x7E, &[1, 2, 3]), [0, 3]);
        // Unknown file.
        let mut st = Push::default();
        st.raw(&[0; 12]).text("Nope.fmp12").text("host").u16(8);
        let r = perform(&t.host, &mut s, "h", "t", &frame(0x4E, 0, &st.done()));
        assert_eq!(r[r.len() - 2..], err::NO_FILE.to_be_bytes());
    }
}
