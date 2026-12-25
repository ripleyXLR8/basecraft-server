//! Perform Script on Server (HOST-04, docs/protocol/scripts.md): the
//! script runs on the host in a session of its own, with BaseCraft's
//! script engine over the hosted file loaded as a database.

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::time::Instant;

use calc::Value;
use engine::Database;
use fmp12::schema::DataType;
use fmp12::scripts::StepParams;
use fmp12::write::Entry;
use script::{Host, Window};

use crate::hosting::Hosted;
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

/// A step id no step has: the engine hands it to [`Host::other`].
const SKIPPED: u16 = u16::MAX;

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
/// serial number a client took meanwhile. `Err` when the account
/// does not log in or the file does not load (3), or `f` fails (nothing
/// is saved). Globals set during the run are not saved.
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
    f: impl FnOnce(&mut Database, &fmp12::File) -> Result<T, u32>,
) -> Result<(T, Saved), u32> {
    let mut shared = hosted.lock_db();
    let (file, session) = {
        let mut st = hosted.lock_store().map_err(|_| UNAVAILABLE)?;
        let session = st.security.login(account, password).map_err(|e| {
            eprintln!("  {account:?} not logged in: {e:?}");
            UNAVAILABLE
        })?;
        catch_up(&mut shared, &mut st, account, password)?;
        (Arc::clone(&st.file), session)
    };
    let db = shared.as_mut().ok_or(UNAVAILABLE)?;
    db.access.session = Some(session);
    db.access.denied = None;
    let globals: Vec<_> = db.tables.iter().map(|t| t.globals.clone()).collect();
    let before = snapshot(db);
    let stores = containers(db);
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
    let out = match out {
        Ok(o) => o,
        Err(e) => {
            undo(&mut shared, &file, &records, unsure);
            return Err(e);
        }
    };
    let mut saved = Saved::default();
    if changed.is_empty() {
        if unsure {
            *shared = None;
        }
        return Ok((out, saved));
    }
    let Some(mut st) = hosted.lock_for_write() else {
        eprintln!("  file paused or closed during the run, nothing saved");
        undo(&mut shared, &file, &records, unsure);
        saved.error = UNAVAILABLE;
        return Ok((out, saved));
    };
    if let Some(why) = conflict(&st, owner, &changed) {
        eprintln!("  {why}, nothing saved");
        undo(&mut shared, &file, &records, unsure);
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
        false => commit(db, &mut st, &changed),
    };
    if let Err(e) = written {
        eprintln!("  changes not saved: {e}");
        let file = Arc::clone(&st.file);
        undo(&mut shared, &file, &records, unsure);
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

/// Container stores by table: id and use count.
fn containers(db: &Database) -> Vec<Vec<(u32, u32)>> {
    db.tables
        .iter()
        .map(|t| t.containers.iter().map(|(i, s)| (*i, s.uses)).collect())
        .collect()
}

/// Writes the run's changed records as a client's commit is written
/// ([`Store::commit`]: in place, indexes updated), then moves serial
/// numbers past the values of the records created.
fn commit(db: &Database, st: &mut Store, changed: &[(u32, (u32, u32))]) -> Result<(), String> {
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
    st.commit(&uploads, &list)?;
    let created: BTreeSet<u32> = changed
        .iter()
        .filter(|(c, _)| *c == notify::RECORD_NEW)
        .map(|(_, (t, _))| *t)
        .collect();
    for tb in db.tables.iter().filter(|t| created.contains(&t.id)) {
        for f in tb.fields.iter().filter(|f| f.def.auto_serial()) {
            let top = tb
                .records
                .iter()
                .filter_map(|r| r.values.get(&f.id)?.trim().parse::<i64>().ok())
                .max();
            let Some(top) = top else { continue };
            let want = top + f.def.serial_increment() as i64;
            let next = st.field(tb.id, f.id).map(|d| d.serial_next);
            if next.is_some_and(|n| n.trim().parse::<i64>().is_ok_and(|n| n < want)) {
                st.set_serial(tb.id, f.id, &want.to_string())?;
            }
        }
    }
    Ok(())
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
fn conflict(st: &Store, owner: u64, changed: &[(u32, (u32, u32))]) -> Option<&'static str> {
    // ponytail: any other change to the file during the run refuses the
    // save; rebase the run's records onto a fresh load if that shows.
    if st.behind.all {
        return Some("the file changed during the run");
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

/// The file's scripts for the host: steps FileMaker Server does not run
/// return 3.
pub fn engine(file: &fmp12::File) -> Result<script::Engine, u32> {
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
        } else if NOT_ON_SERVER.contains(&s.id) {
            // The engine matches some steps by their parameters alone.
            s.id = SKIPPED;
            s.params = StepParams::Other;
        }
    }
    Ok(eng)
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

/// Runs script `id` in `window`; the outcome and the window at its end.
pub fn perform(
    db: &mut Database,
    eng: &mut script::Engine,
    window: Window,
    id: u32,
    parameter: &str,
) -> (script::Outcome, Window) {
    let (out, window, _) = perform_finds(db, eng, window, id, parameter);
    (out, window)
}

/// [`perform`], with the (table, field) pairs its finds searched.
fn perform_finds(
    db: &mut Database,
    eng: &mut script::Engine,
    window: Window,
    id: u32,
    parameter: &str,
) -> (script::Outcome, Window, BTreeSet<(u32, u32)>) {
    // The engine checks the scripts a script calls, not the first one.
    if db.script_access(id) == fmp12::security::NO_ACCESS {
        let out = script::Outcome {
            result: Value::empty(),
            last_error: engine::PRIVILEGES,
            halted: false,
        };
        return (out, window, BTreeSet::new());
    }
    let mut host = ServerHost {
        db,
        window,
        found_on: BTreeSet::new(),
    };
    let out = eng.perform(&mut host, id, Some(Value::text(parameter)));
    (out, host.window, host.found_on)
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
/// are not overwritten: nothing is saved and the error is 301.
pub fn run(hosted: &Hosted, owner: u64, account: &str, password: &str, req: &Request) -> Ran {
    let r = transact(hosted, owner, account, password, |db, file| {
        let mut eng = engine(file)?;
        let window = Window::new(db, start_layout(db, file));
        let (out, _, found_on) = perform_finds(db, &mut eng, window, req.script, &req.parameter);
        Ok((out, found_on))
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
        assert!(fmp12::scripts::step_name(SKIPPED).is_none());
    }
}
