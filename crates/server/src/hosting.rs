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
    /// The database folder it is in (the main one or an additional one).
    pub dir: std::path::PathBuf,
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

/// The hosted files: those found at start, then those dropped into a
/// database folder later ([`Host::rescan`]).
#[derive(Default)]
pub struct Files {
    first: Vec<Hosted>,
    // ponytail: files found while running are leaked, one per new file
    // name for the server's life; use Arc<Hosted> if that ever matters.
    added: Mutex<Vec<&'static Hosted>>,
}

impl Files {
    pub fn iter(&self) -> std::vec::IntoIter<&Hosted> {
        let mut v: Vec<&Hosted> = self.first.iter().collect();
        if let Ok(a) = self.added.lock() {
            v.extend(a.iter().copied());
        }
        v.into_iter()
    }

    pub fn len(&self) -> usize {
        self.first.len() + self.added.lock().map_or(0, |a| a.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl std::ops::Index<usize> for Files {
    type Output = Hosted;
    fn index(&self, i: usize) -> &Hosted {
        &self.first[i]
    }
}

impl<'a> IntoIterator for &'a Files {
    type Item = &'a Hosted;
    type IntoIter = std::vec::IntoIter<&'a Hosted>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// The hosted files.
#[derive(Default)]
pub struct Host {
    /// The database folder (empty when none).
    pub dir: std::path::PathBuf,
    /// Additional database folders (HOST-01): hosted like the main one.
    pub dirs: Vec<std::path::PathBuf>,
    pub files: Files,
    /// Sessions to notify of changes (`REQUEST_NOTIFICATION`).
    pub subs: Mutex<Vec<crate::notify::Sub>>,
    /// Per lock owner, the name other users see in "record in use":
    /// the client's user name and the account (commands.md `0x3C`).
    pub users: Mutex<std::collections::HashMap<u64, String>>,
    /// "Filter databases" off (SEC-01): the file list shows every hosted
    /// file, with or without credentials.
    pub list_all_files: bool,
    /// Most FileMaker Pro clients logged in at once (0: no limit, SEC-01).
    pub max_clients: usize,
    /// A backup of hosted files is running (HOST-02).
    pub backing_up: std::sync::atomic::AtomicBool,
    /// Asked to stop the running backup (HOST-02, `Host::cancel_backup`).
    pub cancel: std::sync::atomic::AtomicBool,
    /// Held by the running backup of hosted files: one at a time.
    pub backup_lock: Mutex<()>,
    /// Held by [`Host::rescan`]: two rescans never add the same file twice.
    rescan_lock: Mutex<()>,
}

impl Host {
    /// Opens every `.fmp12` file of `dir` (B-9). A file that does not
    /// open is logged and skipped.
    pub fn open_dir(dir: &Path, seed: impl Fn() -> u64) -> io::Result<Host> {
        let mut host = Host {
            dir: dir.to_path_buf(),
            ..Host::default()
        };
        host.add_dir(dir, seed)?;
        host.dirs.clear();
        Ok(host)
    }

    /// Hosts the `.fmp12` files of an additional database folder (HOST-01),
    /// open. A name already hosted from another folder is skipped: names
    /// are unique for the whole server (public Claris documentation).
    pub fn add_dir(&mut self, dir: &Path, seed: impl Fn() -> u64) -> io::Result<()> {
        // Uploads left by sessions of an earlier run (containers.md §6).
        crate::http::remove_uploads(dir, None);
        for (name, state) in scan(dir)? {
            if self.by_name(&name).is_some() {
                eprintln!(
                    "database {name:?} in {}: name already hosted, skipped",
                    dir.display()
                );
                continue;
            }
            // Ids from 2, as a host's own files come first.
            let id = self.files.first.len() as u32 + 2;
            if let Some(f) = Hosted::load(dir, &name, id, state, &seed) {
                self.files.first.push(f);
            }
        }
        self.dirs.push(dir.to_path_buf());
        Ok(())
    }

    /// Hosts the files dropped into a database folder since the last scan,
    /// closed, as FileMaker Server lists them (HOST-01 B-6: a file moved
    /// back into the folder reappears closed); a removed file that is back
    /// is listed again, closed. The names added.
    pub fn rescan(&self) -> Vec<String> {
        let _one = self.rescan_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        let dirs = std::iter::once(&self.dir).chain(&self.dirs);
        for dir in dirs.filter(|d| !d.as_os_str().is_empty()) {
            let Ok(names) = scan(dir) else { continue };
            for (name, _) in names {
                if let Some(f) = self.by_name_any(&name) {
                    if f.removed.load(std::sync::atomic::Ordering::Relaxed) && f.dir == *dir {
                        if let Ok(mut st) = f.state.lock() {
                            *st = FileState::Closed;
                        }
                        f.removed.store(false, std::sync::atomic::Ordering::Relaxed);
                        eprintln!("database {name:?}: back in the folder, closed");
                        out.push(name);
                    }
                    continue;
                }
                let Ok(mut added) = self.files.added.lock() else {
                    return out;
                };
                let top = self.files.first.iter().chain(added.iter().copied());
                let id = top.map(|f| f.id).max().unwrap_or(1) + 1;
                // A file still being copied does not load yet: next scan.
                if let Some(f) = Hosted::load(dir, &name, id, FileState::Closed, &crate::random_u64)
                {
                    eprintln!("database {name:?}: new in {}, closed", dir.display());
                    added.push(Box::leak(Box::new(f)));
                    out.push(name);
                }
            }
        }
        out
    }

    /// Cancels the running backup of hosted files: it stops before its
    /// next file and its `_InProgress` folder is removed. False when no
    /// backup runs.
    pub fn cancel_backup(&self) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        let running = self.backing_up.load(SeqCst);
        if running {
            self.cancel.store(true, SeqCst);
        }
        running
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

    /// By name, with or without the extension, ignoring case; not a
    /// removed file.
    pub fn by_name(&self, name: &str) -> Option<&Hosted> {
        self.by_name_any(name)
            .filter(|f| !f.removed.load(std::sync::atomic::Ordering::Relaxed))
    }

    fn by_name_any(&self, name: &str) -> Option<&Hosted> {
        let n = name.to_lowercase();
        self.files.iter().find(|f| {
            let l = f.name.to_lowercase();
            l == n || l.strip_suffix(".fmp12") == Some(n.as_str())
        })
    }
}

impl Hosted {
    /// Reads `dir/name`; `None` (logged) when it does not open.
    fn load(
        dir: &Path,
        name: &str,
        id: u32,
        state: FileState,
        seed: &impl Fn() -> u64,
    ) -> Option<Hosted> {
        let store = match Store::open(&dir.join(name)) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("database {name:?}: not hosted: {e}");
                return None;
            }
        };
        if !store.writable {
            eprintln!("database {name:?}: read-only (unreached leaves)");
        }
        if state == FileState::Open {
            for id in [737, 184] {
                eprintln!("database {name:?}: event {id}");
            }
        }
        Some(Hosted {
            name: name.to_string(),
            dir: dir.to_path_buf(),
            id,
            open_value: seed() as u32,
            ident: seed(),
            state: Mutex::new(state),
            store: Mutex::new(store),
            db: Mutex::new(None),
            removed: Default::default(),
        })
    }

    pub fn state(&self) -> FileState {
        self.state.lock().map_or(FileState::Closed, |s| *s)
    }

    /// An administrator action (HOST-01): the new state, `None` when not
    /// offered in the current one.
    pub fn act(&self, action: Action) -> Option<FileState> {
        // Opening reads the file from disk again: it may have been
        // replaced while closed. A file that no longer opens stays closed.
        // (The store is locked before the state elsewhere: not inside it.)
        if action == Action::Open {
            self.state().apply(action)?;
            let mut st = self.store.lock().ok()?;
            match Store::open(&st.path) {
                Ok(fresh) => *st = fresh,
                Err(e) => {
                    eprintln!("database {:?}: not opened: {e}", self.name);
                    return None;
                }
            }
            drop(st);
            if let Ok(mut db) = self.db.lock() {
                *db = None;
            }
        }
        let mut s = self.state.lock().ok()?;
        let (new, events) = s.apply(action)?;
        for id in events {
            eprintln!("database {:?}: event {id}", self.name);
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
