//! Perform Script on Server (HOST-04, docs/protocol/scripts.md): the
//! script runs on the host in a session of its own, with BaseCraft's
//! script engine over the hosted file loaded as a database.

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::time::Instant;

use calc::Value;
use engine::Database;
use fmp12::schema::DataType;
use fmp12::scripts::StepParams;
use fmp12::triggers::{Triggers, event, mode};
use fmp12::write::Entry;
use script::{Answer, Host, HostInfo, Mode, Outcome, Status, Suspend, UiRequest, Window};

use crate::hosting::{FileState, Hosted};
use crate::notify;
use crate::stack::{Key, Pop};
use crate::store::{Change, Store};

/// Message the host sends when a server script ends (scripts.md §3),
/// with an empty key.
pub const SCRIPT_DONE: u32 = 0x2000;

/// Message on a field definition `[T].[3].[5].[F]` after a server script's
/// find on a field that had no index: FileMaker Server builds the index
/// then (scripts.md §3).
pub const INDEXED: u32 = 0x205;

/// Perform Script on Server, as a step of a server script.
const PERFORM_SCRIPT_ON_SERVER: u16 = 164;

/// "Command is unavailable": what a step FileMaker Server does not run
/// returns.
const UNAVAILABLE: u32 = 3;
/// The lock type of a record being edited (commands.md `0x3C`).
const WRITE_LOCK: u16 = 9;
/// "Record is in use by another user".
const RECORD_IN_USE: u32 = 301;

/// Steps the public Claris documentation marks as not supported in
/// FileMaker Server scripts (each step's "Compatibility" table). They are
/// skipped with error 3, as captured for Show Custom Dialog and Beep.
const NOT_ON_SERVER: &[u16] = &[
    11, 18, 19, 20, 31, 32, 33, 34, 37, 38, 41, 43, 56, 57, 64, 65, 66, 67, 79, 81, 82, 84, 87, 88,
    92, 93, 94, 95, 96, 97, 102, 105, 106, 107, 108, 109, 111, 112, 113, 114, 115, 118, 119, 120,
    128, 129, 131, 139, 140, 142, 143, 146, 148, 149, 151, 156, 158, 159, 161, 165, 166, 167, 169,
    172, 174, 175, 177, 178, 179, 180, 181, 183, 185, 187, 201, 209, 210, 237, 242,
];

/// Steps FileMaker Server runs (at least in part) and this server does not
/// yet: Import Records, Export Records, Send Mail, Export Field Contents,
/// Save Records as PDF. Skipped with error 3 too: without a file system or
/// a mail client the engine would end them with error 0, nothing done.
const NOT_YET: &[u16] = &[35, 36, 63, 132, 144];

/// Added to the id of a step that is not run. No step has such an id: the
/// engine hands it to [`Host::other`].
const SKIPPED: u16 = 0x8000;

/// Step errors one run writes to `Event.log`.
const MAX_LOGGED: usize = 100;

/// A `PERFORM_SCRIPT_ON_SERVER` request (scripts.md §1).
#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub wait: bool,
    pub script: u32,
    pub parameter: String,
}

/// From the top: u16 0 (wait for completion) or 1, the script key, the
/// parameter text, then 8 zero octets left alone.
pub fn request(p: &mut Pop) -> Option<Request> {
    let wait = p.u16()? == 0;
    let script = fmp12::path_int(p.key()?.first()?)?;
    let parameter = p.text()?;
    Some(Request {
        wait,
        script,
        parameter,
    })
}

/// How a run ended.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Ran {
    /// `Exit Script` result as text.
    pub result: String,
    /// `Get ( LastError )` after the last step.
    pub error: u32,
    /// Notifications of the records saved (code and `[T].[5].[R]`), then
    /// [`INDEXED`] on the fields whose index a find asked for.
    pub changes: Vec<(u32, Key)>,
}

struct ServerHost<'a> {
    db: &'a mut Database,
    window: Window,
    /// (table, field) of every field a Perform Find searched.
    found_on: BTreeSet<(u32, u32)>,
    triggers: Triggers,
    /// The run opens the file: OnFirstWindowOpen exists for it. For the
    /// Data API it does not; OnLastWindowClose does, when a step closes the
    /// last window (public Claris documentation).
    session: bool,
    /// OnLastWindowClose has run (a step closed the last window).
    closed: bool,
    /// Errors of the step that just ended: step id and code.
    errors: Vec<(u16, u32)>,
}

impl Host for ServerHost<'_> {
    fn db(&mut self) -> &mut Database {
        self.db
    }
    fn window(&mut self) -> &mut Window {
        &mut self.window
    }
    // Only the steps renamed to SKIPPED come here besides the engine's own
    // unknown steps: both are unavailable on the host.
    fn other(&mut self, _step: &fmp12::scripts::Step) -> u32 {
        UNAVAILABLE
    }
    /// Nobody answers a dialog here: a request to write, send or open
    /// something is refused, so that its step does not end with error 0.
    fn ui(&mut self, r: &UiRequest) -> Answer {
        match r {
            UiRequest::Index { .. }
            | UiRequest::FolderPath { .. }
            | UiRequest::OpenUrl { .. }
            | UiRequest::Import { .. }
            | UiRequest::Export { .. }
            | UiRequest::ExportField { .. }
            | UiRequest::SavePdf { .. }
            | UiRequest::SaveExcel { .. }
            | UiRequest::SaveCopy { .. }
            | UiRequest::PdfDocument { .. }
            | UiRequest::ConfirmFile { .. }
            | UiRequest::NewFile
            | UiRequest::OpenFile => Answer::Cancel,
            _ => Answer::Continue,
        }
    }
    fn error(&mut self, step: &fmp12::scripts::Step, code: u32) -> bool {
        self.errors.push((step.id, code));
        true
    }
    fn trigger(
        &mut self,
        ev: u16,
        object: Option<u64>,
    ) -> Option<(u32, Option<fmp12::scripts::Calc>)> {
        let (w, t) = (&self.window, &self.triggers);
        let bit = match w.mode {
            Mode::Browse => mode::BROWSE,
            Mode::Find => mode::FIND,
            Mode::Preview => mode::PREVIEW,
        };
        let found = match (ev, object) {
            (event::FIRST_WINDOW_OPEN, _) if !self.session => None,
            (event::FIRST_WINDOW_OPEN.., _) => t.file(ev),
            (_, Some(o)) => t.object(w.layout, o, ev, bit),
            (_, None) => t.layout(w.layout, ev, bit),
        }?;
        self.closed |= ev == event::LAST_WINDOW_CLOSE;
        Some((found.script, found.parameter.clone()))
    }
    fn find_performed(&mut self, to: u32, requests: &[engine::Request], _found: usize) {
        let Some(table) = self.db.table_of(to).map(|t| t.id) else {
            return;
        };
        // Criteria on related fields carry the occurrence in the high bits.
        let fields = requests.iter().flat_map(|r| &r.criteria).map(|(f, _)| *f);
        self.found_on
            .extend(fields.filter(|f| *f < 1 << 16).map(|f| (table, f)));
    }
}

/// Modification count and a fingerprint of the stored values, by
/// (table, record).
type Snapshot = BTreeMap<(u32, u32), (u32, u64)>;

fn snapshot(db: &Database) -> Snapshot {
    let mut out = BTreeMap::new();
    for t in &db.tables {
        for r in &t.records {
            let mut h = std::hash::DefaultHasher::new();
            r.values.hash(&mut h);
            out.insert((t.id, r.id), (r.modifications, h.finish()));
        }
    }
    out
}

/// The records changed between two snapshots: notification code and
/// (table, record), table by table.
fn changes(before: &Snapshot, after: &Snapshot) -> Vec<(u32, (u32, u32))> {
    let mut out: Vec<_> = after
        .iter()
        .filter_map(|(k, v)| match before.get(k) {
            None => Some((notify::RECORD_NEW, *k)),
            Some(o) if o != v => Some((notify::RECORD_EDIT, *k)),
            Some(_) => None,
        })
        .collect();
    let gone = before.keys().filter(|k| !after.contains_key(k));
    out.extend(gone.map(|k| (notify::RECORD_DELETE, *k)));
    out.sort_by_key(|(_, (t, _))| *t);
    out
}

/// How the save after [`transact`] went.
#[derive(Debug, Default)]
pub struct Saved {
    /// Notifications of the records saved: code and `[T].[5].[R]`.
    pub changes: Vec<(u32, Key)>,
    /// 0, or why nothing was saved: 301 when a changed record is locked
    /// by another session or was changed meanwhile, 3 when the file could
    /// not be written.
    pub error: u32,
}

/// Runs `f` on the hosted file's database as `account`, then saves the
/// records it changed, unless one of them is locked by a session other
/// than `owner`, was committed by another session during the run, or
/// is a new record whose id a client was given or of a table whose
/// serial number a client took meanwhile. The next serial values it moved
/// are saved too, with or without records. `Err` when the account
/// does not log in, the file does not load or is closed before the save
/// (3), or `f` fails (nothing is saved). Globals set during the run are not saved.
///
/// The database is loaded once per file and kept in step with the
/// store's commits (records read again one by one); the store is locked
/// only to catch up and to save, so clients carry on during a script.
// ponytail: one run at a time per file (the database's lock); give each
// run a copy if parallel server scripts matter.
pub fn transact<T>(
    hosted: &Hosted,
    owner: u64,
    account: &str,
    password: &str,
    f: impl FnOnce(&mut Database, &Opened) -> Result<T, u32>,
) -> Result<(T, Saved), u32> {
    let mut shared = hosted.lock_db();
    let (file, session) = {
        let mut st = hosted.lock_store().map_err(|_| UNAVAILABLE)?;
        let session = st.security.login(account, password).map_err(|e| {
            eprintln!("  {account:?} not logged in: {e:?}");
            UNAVAILABLE
        })?;
        catch_up(&mut shared, &mut st, account, password)?;
        let file = Opened::new(hosted, &st);
        // After the count of closings was read: no close is missed.
        if hosted.state() == FileState::Closed {
            return Err(UNAVAILABLE);
        }
        (file, session)
    };
    let db = shared.as_mut().ok_or(UNAVAILABLE)?;
    db.access.session = Some(session);
    db.access.denied = None;
    let globals: Vec<_> = db.tables.iter().map(|t| t.globals.clone()).collect();
    let before = snapshot(db);
    let stores = containers(db);
    let numbers = serials(db);
    let out = f(db, &file);
    for (t, g) in db.tables.iter_mut().zip(globals) {
        t.globals = g;
    }
    let changed = changes(&before, &snapshot(db));
    let records: BTreeSet<(u32, u32)> = changed.iter().map(|(_, k)| *k).collect();
    // Security edited by the run: loaded again next time.
    let security = !db.access.pending.is_empty();
    let stored = stores != containers(db);
    // Changes not saved that reading records again does not undo.
    let unsure = security || stored;
    let mut moved = serials(db);
    moved.retain(|k, v| numbers.get(k) != Some(v));
    // When nothing is saved, no serial number was used.
    let restore = |shared: &mut Option<Database>| {
        for t in shared.iter_mut().flat_map(|db| db.tables.iter_mut()) {
            for f in t.fields.iter_mut() {
                if let Some(old) = numbers.get(&(t.id, f.id))
                    && moved.contains_key(&(t.id, f.id))
                {
                    f.def.serial_next = old.clone();
                }
            }
        }
    };
    let out = match out {
        Ok(o) => o,
        Err(e) => {
            undo(&mut shared, &file, &records, unsure);
            restore(&mut shared);
            return Err(e);
        }
    };
    let mut saved = Saved::default();
    if changed.is_empty() && moved.is_empty() && !security {
        if stored {
            *shared = None;
        }
        return Ok((out, saved));
    }
    let Ok(mut st) = hosted.lock_store() else {
        *shared = None;
        return Err(UNAVAILABLE);
    };
    // Read before the count of closings, which moves with it.
    let state = hosted.state();
    // The file on disk, or the store, may be another one by now.
    if file.open.closed() {
        eprintln!("  the file was closed during the run, nothing saved");
        *shared = None;
        return Err(UNAVAILABLE);
    }
    if state != FileState::Open {
        eprintln!("  file paused during the run, nothing saved");
        undo(&mut shared, &file, &records, unsure);
        restore(&mut shared);
        saved.error = UNAVAILABLE;
        return Ok((out, saved));
    }
    if let Some(why) = conflict(&st, owner, &changed, &moved) {
        eprintln!("  {why}, nothing saved");
        undo(&mut shared, &file, &records, unsure);
        restore(&mut shared);
        saved.error = RECORD_IN_USE;
        return Ok((out, saved));
    }
    // Other sessions' commits since the start: read before saving.
    if let Err(e) = catch_up(&mut shared, &mut st, account, password) {
        *shared = None;
        return Err(e);
    }
    let Some(db) = shared.as_mut() else {
        return Err(UNAVAILABLE);
    };
    let t = Instant::now();
    let written = match stored || security {
        // Container stores and accounts are written by the engine.
        true => db
            .save(&st.file)
            .map_err(|e| e.to_string())
            .and_then(|b| st.replace(b)),
        false => commit(db, &mut st, &changed, &moved),
    };
    if let Err(e) = written {
        eprintln!("  changes not saved: {e}");
        let file = Arc::clone(&st.file);
        undo(&mut shared, &file, &records, unsure);
        restore(&mut shared);
        saved.error = UNAVAILABLE;
        return Ok((out, saved));
    }
    eprintln!("  {} record(s) saved in {:?}", records.len(), t.elapsed());
    // The values as stored (stored calculations included).
    let file = Arc::clone(&st.file);
    undo(&mut shared, &file, &records, security);
    saved.changes = changed
        .iter()
        .map(|(c, (t, r))| (*c, record_key(*t, *r)))
        .collect();
    Ok((out, saved))
}

/// "Insufficient privileges".
const NO_PRIVILEGE: u32 = 9;

/// Changes the structure of a hosted file as `account`, which needs full
/// access: `f` edits the file and names the tables whose indexes are to
/// be built again. The file is rewritten at once and the shared database
/// loaded again; the caller announces the change. 301 while a FileMaker
/// Pro client holds the schema lock `[8]` (Manage Database open), 9
/// without full access, 3 when the file cannot be edited or written.
/// `f` also gets `busy`: true when a client holds a lock in a table
/// (a record being edited), for `f` to refuse a deletion there with 301.
pub fn edit_schema<T>(
    hosted: &Hosted,
    account: &str,
    password: &str,
    f: impl FnOnce(&mut fmp12::schema_edit::Editor, &dyn Fn(u32) -> bool) -> Result<(T, Vec<u32>), u32>,
) -> Result<T, u32> {
    let mut shared = hosted.lock_db();
    let mut st = hosted.lock_for_write().ok_or(UNAVAILABLE)?;
    let session = st
        .security
        .login(account, password)
        .map_err(|_| UNAVAILABLE)?;
    if !session.privileges().full_access() {
        return Err(NO_PRIVILEGE);
    }
    if st.locks.contains_key(&vec![vec![8u8]]) {
        return Err(RECORD_IN_USE);
    }
    let mut ed = fmp12::schema_edit::Editor::open(&st.file).map_err(|e| {
        eprintln!("  schema not edited: {e}");
        UNAVAILABLE
    })?;
    let locks = &st.locks;
    let busy = |t: u32| {
        let top = [fmp12::save::path_elem(t)];
        locks.keys().any(|k| k.starts_with(&top))
    };
    let (out, tables) = f(&mut ed, &busy)?;
    let mut bytes = ed.finish().map_err(|e| {
        eprintln!("  schema not edited: {e}");
        UNAVAILABLE
    })?;
    for t in tables {
        fmstore::index::rebuild_indexes(&mut bytes, t, fmstore::update::Layout::default())
            .map_err(|e| {
                eprintln!("  index of table {t} not built: {e:?}");
                UNAVAILABLE
            })?;
    }
    st.replace(bytes).map_err(|e| {
        eprintln!("  schema not saved: {e}");
        UNAVAILABLE
    })?;
    // Loaded again, with the new structure, by the next run.
    *shared = None;
    Ok(out)
}

/// The next value of every serial-number field, by (table, field).
fn serials(db: &Database) -> BTreeMap<(u32, u32), String> {
    db.tables
        .iter()
        .flat_map(|t| t.fields.iter().map(move |f| (t.id, f)))
        .filter(|(_, f)| f.def.auto_serial())
        .map(|(t, f)| ((t, f.id), f.def.serial_next.clone()))
        .collect()
}

/// Container stores by table: id and use count.
fn containers(db: &Database) -> Vec<Vec<(u32, u32)>> {
    db.tables
        .iter()
        .map(|t| t.containers.iter().map(|(i, s)| (*i, s.uses)).collect())
        .collect()
}

/// Writes the next serial values the run `moved`, then its changed
/// records as a client's commit is written ([`Store::commit`]: in place,
/// indexes updated). In this order a failure can skip numbers, never give
/// one twice.
fn commit(
    db: &Database,
    st: &mut Store,
    changed: &[(u32, (u32, u32))],
    moved: &BTreeMap<(u32, u32), String>,
) -> Result<(), String> {
    for ((t, f), next) in moved {
        st.set_serial(*t, *f, next)?;
    }
    if changed.is_empty() {
        return Ok(());
    }
    let file = Arc::clone(&st.file);
    let schema = fmp12::schema::tables(&file).map_err(|e| e.to_string())?;
    let mut uploads = Vec::new();
    let mut list = Vec::new();
    for &(code, (t, r)) in changed {
        let delete = code == notify::RECORD_DELETE;
        list.push(Change {
            table: fmp12::save::path_elem(t),
            record: r,
            delete,
        });
        if !delete {
            let s = schema
                .iter()
                .find(|x| x.id == t)
                .ok_or("table not in the file")?;
            uploads.extend(record_entries(db, &file, s, r)?);
        }
    }
    st.commit(&uploads, &list)
}

/// Record `r` of table `s` as a client uploads it in a commit: its
/// values with its stored calculations computed, the record's other
/// non-field keys as the file has them, and its modification count.
fn record_entries(
    db: &Database,
    file: &fmp12::File,
    s: &fmp12::schema::Table,
    r: u32,
) -> Result<Vec<Entry>, String> {
    use fmp12::write::{Item, encode};
    let tb = db.table(s.id).ok_or("table not loaded")?;
    let i = tb
        .records
        .iter()
        .position(|x| x.id == r)
        .ok_or("record not loaded")?;
    let mut values = tb.records[i].values.clone();
    let calcs = tb
        .fields
        .iter()
        .filter(|f| f.calc.is_some() && f.def.stored() && !f.def.global());
    for c in calcs {
        for n in 1..=engine::repetitions(c) {
            let v = db.value_rep(s.id, i, c.id, n);
            values.insert(
                engine::rep_key(c.id, n),
                engine::stored_text(&v, &db.locale),
            );
        }
    }
    let rec = vec![
        fmp12::save::path_elem(s.id),
        vec![5],
        fmp12::save::path_elem(r),
    ];
    let mut out = vec![Entry {
        path: rec.clone(),
        item: vec![0x80],
    }];
    let (mut existed, mut count) = (false, 0);
    let old = fmstore::tree::scan_under(file.bytes(), &rec).map_err(|e| e.to_string())?;
    for (k, v) in old {
        existed = true;
        let key = match k.full.as_slice() {
            [_, _, _, key] if k.kind == fmstore::tree::ItemKind::Value => key.as_slice(),
            _ => continue,
        };
        let int = match key {
            [x] => Some(u32::from(*x)),
            [_, _] => fmp12::path_int(key),
            _ => None,
        };
        if int == Some(252) {
            count = fmp12::save::read_len_int(&v).unwrap_or(0) as u32;
        } else if int.is_some() && fmp12::schema::value_key(key, s).is_none() {
            out.push(Entry {
                path: rec.clone(),
                item: fmp12::save::kv_raw(key, &v),
            });
        }
    }
    for (f, v) in values.iter().filter(|(_, v)| !v.is_empty()) {
        // Style runs (bold, colour...) are kept, fitted to the new text.
        let styled = tb.records[i].styles.get(f).and_then(|s| s.fit(v));
        out.extend(fmp12::save::styled_entries(&rec, *f, v, styled.as_ref()));
    }
    // A save is at least one commit (Database::save counts the same way).
    let m = tb.records[i].modifications;
    let count = if existed { m.max(count + 1) } else { m };
    if count > 0 {
        let data = fmp12::save::len_int(count as u64);
        out.push(Entry {
            path: rec,
            item: encode(&Item::Kv { key: 252, data }),
        });
    }
    Ok(out)
}

/// Why the run's changes cannot be saved, if they cannot.
fn conflict(
    st: &Store,
    owner: u64,
    changed: &[(u32, (u32, u32))],
    moved: &BTreeMap<(u32, u32), String>,
) -> Option<&'static str> {
    // ponytail: any other change to the file during the run refuses the
    // save; rebase the run's records onto a fresh load if that shows.
    if st.behind.all {
        return Some("the file changed during the run");
    }
    if st.behind.serials.iter().any(|k| moved.contains_key(k)) {
        return Some("a client took a serial number during the run");
    }
    for &(code, (t, r)) in changed {
        if st
            .lock_holder(&record_key(t, r), WRITE_LOCK, owner)
            .is_some()
        {
            return Some("a changed record is in use");
        }
        if st.behind.records.contains(&(t, r)) {
            return Some("a changed record was committed meanwhile");
        }
        if code == notify::RECORD_NEW && r <= st.allocated_record(t) {
            return Some("a new record's id was handed to a client");
        }
        // A client took a serial number of the table while the run gave
        // its new records theirs from the value read before: they could
        // be the same.
        if code == notify::RECORD_NEW && st.behind.serials.iter().any(|(st, _)| *st == t) {
            return Some("a client took a serial number during the run");
        }
    }
    None
}

/// Brings the shared database in step with the store: loaded when there
/// is none or the file changed otherwise than by record commits, else
/// the committed records and moved serial numbers read again.
fn catch_up(
    shared: &mut Option<Database>,
    st: &mut Store,
    account: &str,
    password: &str,
) -> Result<(), u32> {
    let behind = std::mem::take(&mut st.behind);
    let db = match shared {
        Some(db) if !behind.all => {
            for (t, f) in behind.serials {
                let def = st.field(t, f);
                let field = db
                    .tables
                    .iter_mut()
                    .find(|x| x.id == t)
                    .and_then(|x| x.fields.iter_mut().find(|x| x.id == f));
                if let (Some(def), Some(field)) = (def, field) {
                    field.def = def;
                }
            }
            if let Err(e) = reread(db, &st.file, &behind.records) {
                eprintln!("  records not read again: {e}");
                *shared = None;
                return Err(UNAVAILABLE);
            }
            db
        }
        _ => {
            let t = Instant::now();
            let db = Database::load_as(&st.file, account, password).map_err(|e| {
                eprintln!("  file not loaded for {account:?}: {e}");
                UNAVAILABLE
            })?;
            eprintln!("  file loaded for server scripts in {:?}", t.elapsed());
            shared.insert(db)
        }
    };
    // Record ids handed to clients and not committed yet.
    for t in db.tables.iter_mut() {
        skip_ids(t, st.allocated_record(t.id));
    }
    Ok(())
}

/// The run's changed `records` read again from `file`, which the
/// database is otherwise in step with; loaded again next time if that
/// fails or `reload`.
fn undo(
    shared: &mut Option<Database>,
    file: &fmp12::File,
    records: &BTreeSet<(u32, u32)>,
    reload: bool,
) {
    let ok = match shared.as_mut() {
        Some(db) if !reload => reread(db, file, records)
            .map_err(|e| eprintln!("  records not read again: {e}"))
            .is_ok(),
        _ => false,
    };
    if !ok {
        *shared = None;
    }
}

/// Reads `records` (table, record) again from `file`: values,
/// modification count, gone when the file no longer has them; and the
/// containers of their tables.
fn reread(
    db: &mut Database,
    file: &fmp12::File,
    records: &BTreeSet<(u32, u32)>,
) -> Result<(), fmp12::Error> {
    if records.is_empty() {
        return Ok(());
    }
    let schema = fmp12::schema::tables(file)?;
    let mut tables = BTreeSet::new();
    for &(t, r) in records {
        let (Some(s), Some(tb)) = (
            schema.iter().find(|x| x.id == t),
            db.tables.iter_mut().find(|x| x.id == t),
        ) else {
            continue;
        };
        tables.insert(t);
        let values = fmp12::schema::records_of(file, s, &[r])?.remove(&r);
        let at = tb.records.iter().position(|x| x.id == r);
        match (values, at) {
            (Some((values, styles)), at) => {
                let rec = [
                    fmp12::save::path_elem(t),
                    vec![5],
                    fmp12::save::path_elem(r),
                ];
                let modifications = fmstore::tree::lookup(file.bytes(), &rec, &[252])
                    .ok()
                    .flatten()
                    .and_then(|v| {
                        let (_, digits) = v.split_first()?;
                        Some(digits.iter().fold(0u32, |a, b| a << 8 | *b as u32))
                    })
                    .unwrap_or(0);
                let new = engine::Record {
                    id: r,
                    values,
                    modifications,
                    calc_basis: Some(engine::FROM_FILE),
                    styles,
                    calc_styles: Default::default(),
                };
                match at {
                    Some(i) => tb.records[i] = new,
                    None => {
                        skip_ids(tb, r);
                        let i = tb.records.partition_point(|x| x.id < r);
                        tb.records.insert(i, new);
                    }
                }
            }
            (None, Some(i)) => {
                tb.records.remove(i);
            }
            (None, None) => {}
        }
    }
    for t in db.tables.iter_mut().filter(|t| tables.contains(&t.id)) {
        if t.fields.iter().any(|f| f.data_type == DataType::Container) {
            t.containers = fmp12::containers::read(file, t.id)?;
        }
    }
    Ok(())
}

/// Moves the table's next record id past `last`: the engine keeps it to
/// itself, and a new record moves it on.
// ponytail: costs one id per call while a client holds a new record.
fn skip_ids(t: &mut engine::Table, last: u32) {
    let top = t.records.iter().map(|r| r.id).max().unwrap_or(0);
    if last <= top {
        return;
    }
    for _ in 0..last - top {
        let i = t.new_record();
        let id = t.records.get(i).map_or(u32::MAX, |r| r.id);
        t.records.pop();
        if id >= last {
            break;
        }
    }
}

/// Tells a run that its file was closed since it began, even when it is
/// open again.
#[derive(Clone)]
struct StillOpen {
    closings: Arc<AtomicU64>,
    at_start: u64,
}

impl StillOpen {
    fn closed(&self) -> bool {
        self.closings.load(SeqCst) != self.at_start
    }
}

/// A hosted file as a run of [`transact`] sees it.
pub struct Opened {
    file: Arc<fmp12::File>,
    open: StillOpen,
    /// `Get ( FileName )`, `Get ( FilePath )` and `Get ( FileSize )`.
    info: HostInfo,
}

impl Opened {
    fn new(hosted: &Hosted, st: &Store) -> Opened {
        let path = std::path::absolute(hosted.dir.join(&hosted.name))
            .unwrap_or_default()
            .to_string_lossy()
            .replace('\\', "/");
        let stem = std::path::Path::new(&hosted.name).file_stem();
        Opened {
            file: Arc::clone(&st.file),
            open: StillOpen {
                closings: Arc::clone(&hosted.closings),
                at_start: hosted.closings.load(SeqCst),
            },
            info: HostInfo {
                file_name: stem.unwrap_or_default().to_string_lossy().into_owned(),
                file_path: format!("file:/{}", path.trim_start_matches('/')),
                file_size: Some(st.file.bytes().len() as u64),
                ..HostInfo::default()
            },
        }
    }
}

impl std::ops::Deref for Opened {
    type Target = fmp12::File;
    fn deref(&self) -> &fmp12::File {
        &self.file
    }
}

/// A file's scripts and script triggers, ready to run on the host.
pub struct Engine {
    run: script::Engine,
    triggers: Triggers,
    info: HostInfo,
    open: StillOpen,
}

impl Engine {
    /// Id of the script named `name` (case-insensitive), folders excluded.
    pub fn script_named(&self, name: &str) -> Option<u32> {
        self.run.script_named(name)
    }

    /// Script `id` exists and is not a folder.
    pub fn has_script(&self, id: u32) -> bool {
        self.run
            .scripts
            .iter()
            .any(|s| s.id == id && !s.is_folder())
    }
}

/// The file's scripts for the host: steps FileMaker Server does not run
/// return 3.
pub fn engine(file: &Opened) -> Result<Engine, u32> {
    let mut eng = script::Engine::load(file).map_err(|e| {
        eprintln!("  server script: scripts not read: {e}");
        UNAVAILABLE
    })?;
    for s in eng.scripts.iter_mut().flat_map(|s| s.steps.iter_mut()) {
        if s.id == PERFORM_SCRIPT_ON_SERVER {
            // ponytail: a nested Perform Script on Server runs as Perform
            // Script in the caller's session (its window, found set and
            // globals; its changes saved with the caller's), always waiting;
            // give it a session of its own if scripts depend on that.
            let (script, parameter) = match &s.params {
                StepParams::PerformScript { script, parameter } => (*script, parameter.clone()),
                _ => (s.inline_id(), s.raw_params.calc(0)),
            };
            s.id = fmp12::scripts::id::PERFORM_SCRIPT;
            s.params = StepParams::PerformScript { script, parameter };
        } else if NOT_ON_SERVER.contains(&s.id) || NOT_YET.contains(&s.id) {
            // The engine matches some steps by their parameters alone.
            s.id |= SKIPPED;
            s.params = StepParams::Other;
        }
    }
    let triggers = fmp12::triggers::triggers(file).map_err(|e| {
        eprintln!("  server script: triggers not read: {e}");
        UNAVAILABLE
    })?;
    Ok(Engine {
        run: eng,
        triggers,
        info: file.info.clone(),
        open: file.open.clone(),
    })
}

/// Where a server session starts: the layout of File Options › Open ›
/// "Switch to layout" when it is ticked and the layout exists, else the
/// first layout of a table (public Claris documentation).
pub fn start_layout(db: &Database, file: &fmp12::File) -> u32 {
    fmp12::triggers::file_options(file.bytes())
        .ok()
        .flatten()
        .filter(|o| o.flags.switch_layout)
        .and_then(|o| o.open_layout)
        .filter(|id| db.layouts.iter().any(|l| l.id == *id))
        .unwrap_or_else(|| {
            db.layouts
                .iter()
                .find(|l| l.table_occurrence != 0)
                .map_or(0, |l| l.id)
        })
}

/// Runs script `id` in `window` for the Data API or OData; the outcome and
/// the window at its end. Error 3 when the file was closed meanwhile: the
/// run ends before its next step.
pub fn perform(
    db: &mut Database,
    eng: &mut Engine,
    window: Window,
    id: u32,
    parameter: &str,
) -> Result<(Outcome, Window), u32> {
    let mut host = ServerHost::new(db, window, eng, false);
    let stop = || eng.open.closed();
    let out = drive(&mut host, &mut eng.run, id, parameter, &stop, &mut |_| {});
    Ok((out.ok_or(UNAVAILABLE)?, host.window))
}

/// A script's outcome and the (table, field) pairs its finds searched.
pub type Ended = (Outcome, BTreeSet<(u32, u32)>);

/// Runs script `id` in a session of its own, as Perform Script on Server
/// and schedules do: the script of OnFirstWindowOpen, the script, then the
/// script of OnLastWindowClose, in one window (public Claris
/// documentation). Step errors go to `Event.log` under `name`. The outcome
/// is the script's own, with the (table, field) pairs the finds searched;
/// `None` when `stop`, or closing the file, ended the run.
pub fn session(
    db: &mut Database,
    file: &Opened,
    name: &str,
    id: u32,
    parameter: &str,
    stop: &dyn Fn() -> bool,
) -> Result<Option<Ended>, u32> {
    let stop = &|| stop() || file.open.closed();
    let mut eng = engine(file)?;
    let window = Window::new(db, start_layout(db, file));
    let names: BTreeMap<u32, String> = eng
        .run
        .scripts
        .iter()
        .map(|s| (s.id, s.name.clone()))
        .collect();
    let mut left = MAX_LOGGED;
    let mut log = |(script, step, code): (Option<u32>, u16, u32)| {
        if left == 0 {
            return;
        }
        left -= 1;
        let script = names.get(&script.unwrap_or(id)).map_or("", String::as_str);
        let step = fmp12::scripts::step_name(step & !SKIPPED).unwrap_or("?");
        crate::logs::event(
            "Error",
            0,
            &format!("{name} : {script} : step \"{step}\": error {code}."),
        );
        if left == 0 {
            let m = format!("{name} : {script}: further step errors are not logged.");
            crate::logs::event(crate::logs::WARNING, 0, &m);
        }
    };
    let mut host = ServerHost::new(db, window, &eng, true);
    let run = &mut eng.run;
    if let Some((opening, _)) = host.trigger(event::FIRST_WINDOW_OPEN, None)
        && drive(&mut host, run, opening, "", stop, &mut log).is_none()
    {
        return Ok(None);
    }
    let Some(out) = drive(&mut host, run, id, parameter, stop, &mut log) else {
        return Ok(None);
    };
    if leave_record(&mut host, run, stop, &mut log).is_none() {
        return Ok(None);
    }
    if !host.closed
        && let Some((closing, _)) = host.trigger(event::LAST_WINDOW_CLOSE, None)
        && (drive(&mut host, run, closing, "", stop, &mut log).is_none()
            || leave_record(&mut host, run, stop, &mut log).is_none())
    {
        return Ok(None);
    }
    Ok(Some((out, host.found_on)))
}

impl<'a> ServerHost<'a> {
    fn new(db: &'a mut Database, mut window: Window, eng: &Engine, session: bool) -> Self {
        window.host = eng.info.clone();
        ServerHost {
            db,
            window,
            found_on: BTreeSet::new(),
            triggers: eng.triggers.clone(),
            session,
            closed: false,
            errors: Vec::new(),
        }
    }
}

/// Runs one script to its end, looking at `stop` before each step; `None`
/// once it says so (a step already running goes to its end). `log` gets
/// the script, step id and code of each step error. A script the account
/// has no access to does not run: error 9, as from a Perform Script step.
fn drive(
    host: &mut ServerHost,
    eng: &mut script::Engine,
    id: u32,
    parameter: &str,
    stop: &dyn Fn() -> bool,
    log: &mut dyn FnMut((Option<u32>, u16, u32)),
) -> Option<Outcome> {
    if eng.scripts.iter().any(|s| s.id == id)
        && host.db.script_access(id) == fmp12::security::NO_ACCESS
    {
        return Some(Outcome {
            result: Value::empty(),
            last_error: engine::PRIVILEGES,
            halted: false,
        });
    }
    let run = eng.start(host, id, Some(Value::text(parameter)));
    go(host, eng, run, stop, log)
}

/// The end of a script's window: a record left open is committed, or
/// reverted when a validation or the script of OnRecordCommit refuses it.
fn leave_record(
    host: &mut ServerHost,
    eng: &mut script::Engine,
    stop: &dyn Fn() -> bool,
    log: &mut dyn FnMut((Option<u32>, u16, u32)),
) -> Option<()> {
    use fmp12::scripts::{Step, id};
    let run = eng.start_step(host, &Step::new(id::COMMIT));
    if go(host, eng, run, stop, log)?.last_error != 0 {
        let run = eng.start_step(host, &Step::new(id::REVERT_RECORD));
        go(host, eng, run, stop, log)?;
    }
    Some(())
}

/// Runs `run` to its end, or until `stop` ([`drive`]).
fn go(
    host: &mut ServerHost,
    eng: &mut script::Engine,
    mut run: script::Run,
    stop: &dyn Fn() -> bool,
    log: &mut dyn FnMut((Option<u32>, u16, u32)),
) -> Option<Outcome> {
    // Suspended before every step.
    run.set_debug(true);
    let mut answer = Answer::Start;
    loop {
        let at = run.current();
        let status = run.resume(eng, host, answer);
        for (step, code) in std::mem::take(&mut host.errors) {
            // After a trigger's script `at` is that script's last step.
            let script = at.filter(|(s, i)| {
                let s = eng.scripts.iter().find(|x| x.id == *s);
                s.and_then(|s| s.steps.get(*i))
                    .is_some_and(|x| x.id == step)
            });
            log((script.map(|a| a.0), step, code));
        }
        answer = match status {
            Status::Finished(o) => return Some(o),
            Status::Suspended(_) if stop() => return None,
            Status::Suspended(Suspend::Dialog(d)) => Answer::Dialog(host.dialog(&d)),
            Status::Suspended(Suspend::Ui(r)) => host.ui(&r),
            Status::Suspended(Suspend::Pause(_) | Suspend::Breakpoint | Suspend::Busy) => {
                Answer::Continue
            }
        };
    }
}

/// The `[T].[3].[5].[F]` keys of the fields in `found_on` that have no
/// index and would get one built by a find ("Automatically create indexes
/// as needed"), each announced once per hosted file.
// ponytail: the index is not written into the file; the host computes it
// for each find as before (Store::index).
fn indexed(hosted: &Hosted, found_on: &BTreeSet<(u32, u32)>) -> Vec<Key> {
    use fmp12::save::path_elem;
    let Ok(mut st) = hosted.lock_store() else {
        return Vec::new();
    };
    let Ok(tables) = fmp12::schema::tables(&st.file) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for &(t, f) in found_on {
        let Some(def) = tables
            .iter()
            .find(|x| x.id == t)
            .and_then(|x| x.fields.get(&f))
        else {
            continue;
        };
        let builds = def.indexing() == fmp12::schema::Indexing::None
            && def.auto_index()
            && def.stored()
            && !def.global();
        if builds && st.indexed.insert((t, f)) {
            out.push(vec![path_elem(t), vec![3], vec![5], path_elem(f)]);
        }
    }
    out
}

/// Runs `req` against the hosted file as `account`, then saves the records
/// it changed. Records locked by another session (`owner` is the caller)
/// are not overwritten: nothing is saved and the error is 301. Closing the
/// file ends the run: nothing is saved and the error is 3.
pub fn run(hosted: &Hosted, owner: u64, account: &str, password: &str, req: &Request) -> Ran {
    let r = transact(hosted, owner, account, password, |db, file| {
        let name = &hosted.name;
        session(db, file, name, req.script, &req.parameter, &|| false)?.ok_or(UNAVAILABLE)
    });
    match r {
        Ok(((out, found_on), mut saved)) => Ran {
            result: out.result.to_text(),
            error: if saved.error != 0 {
                saved.error
            } else {
                out.last_error
            },
            changes: {
                let idx = indexed(hosted, &found_on);
                saved.changes.extend(idx.into_iter().map(|k| (INDEXED, k)));
                saved.changes
            },
        },
        Err(error) => Ran {
            error,
            ..Ran::default()
        },
    }
}

fn record_key(table: u32, record: u32) -> Key {
    use fmp12::save::path_elem;
    vec![path_elem(table), vec![5], path_elem(record)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denied_steps_are_the_documented_ones() {
        for id in [87, 93, 41, 43, 111] {
            assert!(NOT_ON_SERVER.contains(&id), "{id}");
        }
        for (id, name) in [
            (87, "Show Custom Dialog"),
            (93, "Beep"),
            (66, "Speak"),
            (210, "Perform Script on Server with Callback"),
        ] {
            assert_eq!(fmp12::scripts::step_name(id), Some(name));
        }
        // Server-side steps stay: Set Field, Exit Script, Perform Find.
        for id in [76, 103, 28] {
            assert!(!NOT_ON_SERVER.contains(&id));
        }
        for id in NOT_YET {
            assert!(!NOT_ON_SERVER.contains(id), "{id}");
            assert!(fmp12::scripts::step_name(SKIPPED | id).is_none());
        }
    }
}
