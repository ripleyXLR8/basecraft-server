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

/// Stored values by table id, record id.
type Snapshot = BTreeMap<u32, BTreeMap<u32, BTreeMap<u32, String>>>;

fn snapshot(db: &Database) -> Snapshot {
    db.tables
        .iter()
        .map(|t| {
            let recs = t.records.iter().map(|r| (r.id, r.values.clone()));
            (t.id, recs.collect())
        })
        .collect()
}

/// Runs `req` against the hosted file as `account`, then saves the records
/// it changed. Records locked by another session (`owner` is the caller)
/// are not overwritten: nothing is saved and the error is 301.
// ponytail: the caller holds the store lock for the whole run, so other
// sessions of the file wait for a long script; run on a snapshot and
// merge if that shows.
pub fn run(st: &mut Store, owner: u64, account: &str, password: &str, req: &Request) -> Ran {
    let fail = |error| Ran {
        error,
        ..Ran::default()
    };
    // ponytail: the whole file is loaded per run; keep a database per
    // file if large files run scripts often.
    let mut db = match Database::load_as(&st.file, account, password) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("  server script: file not loaded: {e}");
            return fail(UNAVAILABLE);
        }
    };
    let mut eng = match script::Engine::load(&st.file) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("  server script: scripts not read: {e}");
            return fail(UNAVAILABLE);
        }
    };
    for s in eng.scripts.iter_mut().flat_map(|s| s.steps.iter_mut()) {
        if NOT_ON_SERVER.contains(&s.id) {
            // The engine matches some steps by their parameters alone.
            s.id = SKIPPED;
            s.params = fmp12::scripts::StepParams::Other;
        }
    }
    // ponytail: the session starts on the first layout of a table, not on
    // the file's "Switch to layout" open option.
    let layout = db
        .layouts
        .iter()
        .find(|l| l.table_occurrence != 0)
        .map_or(0, |l| l.id);
    let before = snapshot(&db);
    let mut host = ServerHost {
        window: Window::new(&db, layout),
        db: &mut db,
    };
    let out = eng.perform(&mut host, req.script, Some(Value::text(&req.parameter)));
    let mut ran = Ran {
        result: out.result.to_text(),
        error: out.last_error,
        changes: Vec::new(),
    };
    let after = snapshot(&db);
    for (t, recs) in &after {
        let old = before.get(t);
        for (r, v) in recs {
            let code = match old.and_then(|o| o.get(r)) {
                None => notify::RECORD_NEW,
                Some(o) if o != v => notify::RECORD_EDIT,
                Some(_) => continue,
            };
            ran.changes.push((code, record_key(*t, *r)));
        }
        for r in old.into_iter().flat_map(|o| o.keys()) {
            if !recs.contains_key(r) {
                ran.changes
                    .push((notify::RECORD_DELETE, record_key(*t, *r)));
            }
        }
    }
    if ran.changes.is_empty() {
        return ran;
    }
    if ran
        .changes
        .iter()
        .any(|(_, k)| st.locks.get(k).is_some_and(|(o, _)| *o != owner))
    {
        eprintln!("  server script: a changed record is in use, nothing saved");
        ran.changes.clear();
        ran.error = RECORD_IN_USE;
        return ran;
    }
    let saved = db
        .save(&st.file)
        .map_err(|e| e.to_string())
        .and_then(|b| st.replace(b));
    if let Err(e) = saved {
        eprintln!("  server script: changes not saved: {e}");
        ran.changes.clear();
        ran.error = UNAVAILABLE;
    }
    ran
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
