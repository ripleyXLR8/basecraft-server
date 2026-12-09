//! Hosted file states and administrator actions (HOST-01).

use std::io;
use std::path::Path;
use std::sync::Mutex;

use crate::store::Store;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileState {
    Closed,
    Open,
    Paused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Open,
    Pause,
    Resume,
    Close,
    Verify,
}

impl FileState {
    /// The new state and the `Event.log` ids written, in order (HOST-01 B-2 to
    /// B-5), or `None` when the action is not offered in this state (B-1).
    ///
    /// Close with clients connected logs 168 only once the last client has
    /// left (B-3); this table gives the sequence for an idle file.
    pub fn apply(self, action: Action) -> Option<(FileState, &'static [u16])> {
        use FileState::*;
        Some(match (self, action) {
            (Closed, Action::Open) => (Open, &[737, 184]),
            (Open, Action::Pause) => (Paused, &[739, 422]),
            (Paused, Action::Resume) => (Open, &[740, 426]),
            (Open | Paused, Action::Close) => (Closed, &[738, 168]),
            (Open | Paused, Action::Verify) => (Open, &[741, 168, 694, 687, 633, 184]),
            _ => return None,
        })
    }
}

/// The `Event.log` message of a file event (HOST-01, ADM-03), in our
/// words; the administrator is the actor of 737 to 741.
pub fn event_text(id: u16, file: &str) -> String {
    match id {
        737 => format!("Database \"{file}\" opened by \"administrator\"..."),
        738 => format!("Database \"{file}\" closed by \"administrator\"..."),
        739 => format!("Database \"{file}\" paused by \"administrator\"..."),
        740 => format!("Database \"{file}\" resumed by \"administrator\"..."),
        741 => format!("Database \"{file}\" closed for verification by \"administrator\"..."),
        168 => format!("Database \"{file}\" closed."),
        184 => format!("Database \"{file}\" opened."),
        422 => format!("Database \"{file}\" paused."),
        426 => format!("Database \"{file}\" resumed."),
        633 => format!("Consistency check of database \"{file}\" passed."),
        687 => format!("Consistency check of database \"{file}\" started..."),
        694 => format!("Opening database \"{file}\" with a consistency check..."),
        _ => format!("Database \"{file}\": event {id}."),
    }
}

/// Lists the `.fmp12` files of a database folder. Per B-9 ("automatically open
/// databases that are in the database folders") they all start open.
// ponytail: top level only; HOST-01 B-8 allows one level of subfolders.
pub fn scan(dir: &Path) -> io::Result<Vec<(String, FileState)>> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let is_fmp12 = path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("fmp12"));
        if is_fmp12
            && path.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
        {
            files.push((name.to_string(), FileState::Open));
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

/// A file of the database folder, as clients see it.
pub struct Hosted {
    pub name: String,
    /// Quoted in every command header once the file is open (`OPEN_FILE`).
    pub id: u32,
    /// The `OPEN_FILE` value the LOGIN key mixes in (authentication.md §3.2).
    pub open_value: u32,
    /// The `OPEN_FILE` reply's u64 (commands.md, `0x4E`).
    pub ident: u64,
    pub state: Mutex<FileState>,
    /// One writer per file: every read and write goes through this lock.
    pub store: Mutex<Store>,
    /// The file loaded for server scripts and the Data API, kept in step
    /// with the store (`scripts::transact`); `None` until first used.
    pub db: Mutex<Option<engine::Database>>,
    /// Removed from hosting by an administrator (API-03): moved out of the
    /// database folder, never opened again.
    pub removed: std::sync::atomic::AtomicBool,
}

/// The hosted files.
#[derive(Default)]
pub struct Host {
    /// The database folder (empty when none).
    pub dir: std::path::PathBuf,
    pub files: Vec<Hosted>,
    /// Sessions to notify of changes (`REQUEST_NOTIFICATION`).
    pub subs: Mutex<Vec<crate::notify::Sub>>,
    /// Per lock owner, the name other users see in "record in use":
    /// the client's user name and the account (commands.md `0x3C`).
    pub users: Mutex<std::collections::HashMap<u64, String>>,
    /// "Filter databases" off (SEC-01): the file list shows every hosted
    /// file, with or without credentials.
    pub list_all_files: bool,
    /// Most FileMaker Pro clients logged in at once (0: no limit, SEC-01);
    /// the Admin API changes it while the server runs (ADM-01).
    pub max_clients: std::sync::atomic::AtomicUsize,
}

impl Host {
    /// Opens every `.fmp12` file of `dir` (B-9). A file that does not
    /// open is logged and skipped.
    pub fn open_dir(dir: &Path, seed: impl Fn() -> u64) -> io::Result<Host> {
        let mut files = Vec::new();
        // Uploads left by sessions of an earlier run (containers.md §6).
        crate::http::remove_uploads(dir, None);
        for (name, state) in scan(dir)? {
            match Store::open(&dir.join(&name)) {
                Ok(store) => {
                    if !store.writable {
                        eprintln!("database {name:?}: read-only (unreached leaves)");
                    }
                    crate::logs::event(
                        crate::logs::INFO,
                        418,
                        &format!("Opening database \"{name}\"..."),
                    );
                    crate::logs::event(crate::logs::INFO, 184, &event_text(184, &name));
                    files.push(Hosted {
                        name,
                        // Ids from 2, as a host's own files come first.
                        id: files.len() as u32 + 2,
                        open_value: seed() as u32,
                        ident: seed(),
                        state: Mutex::new(state),
                        store: Mutex::new(store),
                        db: Mutex::new(None),
                        removed: Default::default(),
                    })
                }
                Err(e) => eprintln!("database {name:?}: not hosted: {e}"),
            }
        }
        Ok(Host {
            dir: dir.to_path_buf(),
            files,
            ..Host::default()
        })
    }

    pub fn by_id(&self, id: u32) -> Option<&Hosted> {
        self.files.iter().find(|f| f.id == id)
    }

    /// Posts a message built per subscriber to every other session that
    /// watches `file`.
    pub fn notify(&self, file: u32, owner: u64, msg: impl Fn(&crate::notify::Sub) -> Vec<u8>) {
        let Ok(subs) = self.subs.lock() else { return };
        for s in subs.iter().filter(|s| s.file == file && s.owner != owner) {
            s.outbox.post(&msg(s));
        }
    }

    /// By name, with or without the extension, ignoring case.
    pub fn by_name(&self, name: &str) -> Option<&Hosted> {
        let n = name.to_lowercase();
        self.files.iter().find(|f| {
            let l = f.name.to_lowercase();
            l == n || l.strip_suffix(".fmp12") == Some(n.as_str())
        })
    }
}

impl Hosted {
    pub fn state(&self) -> FileState {
        self.state.lock().map_or(FileState::Closed, |s| *s)
    }

    /// An administrator action (HOST-01): the new state, `None` when not
    /// offered in the current one.
    pub fn act(&self, action: Action) -> Option<FileState> {
        let mut s = self.state.lock().ok()?;
        let (new, events) = s.apply(action)?;
        for id in events {
            crate::logs::event(
                crate::logs::INFO,
                u32::from(*id),
                &event_text(*id, &self.name),
            );
        }
        *s = new;
        Some(new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host01_t1_to_t6() {
        use Action::*;
        let open = FileState::Open;
        assert_eq!(
            open.apply(Pause),
            Some((FileState::Paused, &[739, 422][..]))
        );
        assert_eq!(
            FileState::Paused.apply(Resume),
            Some((open, &[740, 426][..]))
        );
        assert_eq!(
            open.apply(Close),
            Some((FileState::Closed, &[738, 168][..]))
        );
        assert_eq!(FileState::Closed.apply(Open), Some((open, &[737, 184][..])));
        assert_eq!(open.apply(Verify).map(|r| r.1.len()), Some(6));
        // B-1: what the console does not offer.
        assert_eq!(FileState::Closed.apply(Pause), None);
        assert_eq!(FileState::Closed.apply(Verify), None);
        assert_eq!(open.apply(Resume), None);
        assert_eq!(FileState::Paused.apply(Pause), None);
    }
}
