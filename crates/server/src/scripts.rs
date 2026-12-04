//! Perform Script on Server (HOST-04, docs/protocol/scripts.md): the
//! script runs on the host in a session of its own, with BaseCraft's
//! script engine over the hosted file loaded as a database.

use std::collections::BTreeMap;

use calc::Value;
use engine::Database;
use script::{Host, Window};

use crate::notify;
use crate::stack::{Key, Pop};
use crate::store::Store;

/// Message the host sends when a server script ends (scripts.md §3),
/// with an empty key.
pub const SCRIPT_DONE: u32 = 0x2000;

/// "Command is unavailable": what a step FileMaker Server does not run
/// returns.
const UNAVAILABLE: u32 = 3;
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
    /// Notifications of the records saved: code and `[T].[5].[R]`.
    pub changes: Vec<(u32, Key)>,
}

struct ServerHost<'a> {
    db: &'a mut Database,
    window: Window,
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
}

/// Modification count and stored values by table id, record id.
type Snapshot = BTreeMap<u32, BTreeMap<u32, (u32, BTreeMap<u32, String>)>>;

fn snapshot(db: &Database) -> Snapshot {
    db.tables
        .iter()
        .map(|t| {
            let recs = t
                .records
                .iter()
                .map(|r| (r.id, (r.modifications, r.values.clone())));
            (t.id, recs.collect())
        })
        .collect()
}

/// The record notifications between two snapshots: code and `[T].[5].[R]`.
fn changes(before: &Snapshot, after: &Snapshot) -> Vec<(u32, Key)> {
    let mut out = Vec::new();
    for (t, recs) in after {
        let old = before.get(t);
        for (r, v) in recs {
            let code = match old.and_then(|o| o.get(r)) {
                None => notify::RECORD_NEW,
                Some(o) if o != v => notify::RECORD_EDIT,
                Some(_) => continue,
            };
            out.push((code, record_key(*t, *r)));
        }
        for r in old.into_iter().flat_map(|o| o.keys()) {
            if !recs.contains_key(r) {
                out.push((notify::RECORD_DELETE, record_key(*t, *r)));
            }
        }
    }
    out
}

/// How the save after [`transact`] went.
#[derive(Debug, Default)]
pub struct Saved {
    /// Notifications of the records saved: code and `[T].[5].[R]`.
    pub changes: Vec<(u32, Key)>,
    /// 0, or why nothing was saved: 301 when a changed record is locked
    /// by another session, 3 when the file could not be written.
    pub error: u32,
}

/// Loads the hosted file as `account`, runs `f` on it, then saves the
/// records it changed, unless one of them is locked by a session other
/// than `owner`. `Err` when the file does not load (3) or `f` fails
/// (nothing is saved).
// ponytail: the caller holds the store lock and the whole file is
// loaded per call; keep a database per file if large files show it.
pub fn transact<T>(
    st: &mut Store,
    owner: u64,
    account: &str,
    password: &str,
    f: impl FnOnce(&mut Database, &fmp12::File) -> Result<T, u32>,
) -> Result<(T, Saved), u32> {
    let mut db = Database::load_as(&st.file, account, password).map_err(|e| {
        eprintln!("  file not loaded for {account:?}: {e}");
        UNAVAILABLE
    })?;
    let before = snapshot(&db);
    let out = f(&mut db, &st.file)?;
    let mut saved = Saved {
        changes: changes(&before, &snapshot(&db)),
        error: 0,
    };
    if saved.changes.is_empty() {
        return Ok((out, saved));
    }
    if saved
        .changes
        .iter()
        .any(|(_, k)| st.locks.get(k).is_some_and(|(o, _)| *o != owner))
    {
        eprintln!("  a changed record is in use, nothing saved");
        saved.changes.clear();
        saved.error = RECORD_IN_USE;
        return Ok((out, saved));
    }
    let written = db
        .save(&st.file)
        .map_err(|e| e.to_string())
        .and_then(|b| st.replace(b));
    if let Err(e) = written {
        eprintln!("  changes not saved: {e}");
        saved.changes.clear();
        saved.error = UNAVAILABLE;
    }
    Ok((out, saved))
}

/// The file's scripts for the host: steps FileMaker Server does not run
/// return 3.
pub fn engine(file: &fmp12::File) -> Result<script::Engine, u32> {
    let mut eng = script::Engine::load(file).map_err(|e| {
        eprintln!("  server script: scripts not read: {e}");
        UNAVAILABLE
    })?;
    for s in eng.scripts.iter_mut().flat_map(|s| s.steps.iter_mut()) {
        if NOT_ON_SERVER.contains(&s.id) {
            // The engine matches some steps by their parameters alone.
            s.id = SKIPPED;
            s.params = fmp12::scripts::StepParams::Other;
        }
    }
    Ok(eng)
}

/// The first layout of a table, where a server session starts.
// ponytail: not the file's "Switch to layout" open option.
pub fn first_layout(db: &Database) -> u32 {
    db.layouts
        .iter()
        .find(|l| l.table_occurrence != 0)
        .map_or(0, |l| l.id)
}

/// Runs script `id` in `window`; the outcome and the window at its end.
pub fn perform(
    db: &mut Database,
    eng: &mut script::Engine,
    window: Window,
    id: u32,
    parameter: &str,
) -> (script::Outcome, Window) {
    let mut host = ServerHost { db, window };
    let out = eng.perform(&mut host, id, Some(Value::text(parameter)));
    (out, host.window)
}

/// Runs `req` against the hosted file as `account`, then saves the records
/// it changed. Records locked by another session (`owner` is the caller)
/// are not overwritten: nothing is saved and the error is 301.
pub fn run(st: &mut Store, owner: u64, account: &str, password: &str, req: &Request) -> Ran {
    let r = transact(st, owner, account, password, |db, file| {
        let mut eng = engine(file)?;
        let window = Window::new(db, first_layout(db));
        Ok(perform(db, &mut eng, window, req.script, &req.parameter).0)
    });
    match r {
        Ok((out, saved)) => Ran {
            result: out.result.to_text(),
            error: if saved.error != 0 {
                saved.error
            } else {
                out.last_error
            },
            changes: saved.changes,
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
