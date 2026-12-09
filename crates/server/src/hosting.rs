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
    /// Encrypted on disk (SEC-04).
    pub ear: Option<Ear>,
}

/// An encrypted file (SEC-04): it opens only with its encryption
/// password, given by an administrator or saved in the key file.
pub struct Ear {
    /// The password hint stored in the file.
    pub hint: String,
    /// The store holds the decrypted file; false: a [`Store::locked`]
    /// stand-in.
    pub loaded: std::sync::atomic::AtomicBool,
}

/// The key file (`--ear-keys`, SEC-04): a JSON object of file name →
/// encryption password, written by an administrator or by the Admin API
/// ("save the encryption password"). Missing: no saved password.
pub mod keys {
    use std::path::Path;

    use serde_json::{Map, Value};

    fn read(path: &Path) -> Map<String, Value> {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|t| serde_json::from_str::<Map<String, Value>>(&t).ok())
            .unwrap_or_default()
    }

    /// The saved password of `name`, by file name ignoring case.
    pub fn get(path: &Path, name: &str) -> Option<String> {
        read(path)
            .into_iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .and_then(|(_, v)| v.as_str().map(str::to_string))
    }

    /// Saves (`Some`) or clears (`None`) the password of `name`. The file
    /// is replaced atomically and, on Unix, readable by its owner only.
    pub fn set(path: &Path, name: &str, password: Option<&str>) -> std::io::Result<()> {
        let mut m = read(path);
        m.retain(|k, _| !k.eq_ignore_ascii_case(name));
        if let Some(p) = password {
            m.insert(name.to_string(), Value::from(p));
        }
        let text = serde_json::to_string_pretty(&m).map_err(std::io::Error::other)? + "\n";
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, text)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&tmp, path)
    }
}

/// The first page of `path`, enough to tell an encrypted file and read
/// its hint.
fn head(path: &Path) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let mut b = Vec::new();
    std::fs::File::open(path)?.take(4096).read_to_end(&mut b)?;
    Ok(b)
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
    /// Saved encryption passwords (`--ear-keys`, SEC-04).
    pub ear_keys: Option<std::path::PathBuf>,
    /// Failed logins on port 5003 and the Data API (NET-04).
    pub lockout: crate::lockout::Lockout,
}

impl Host {
    /// Opens every `.fmp12` file of `dir` (B-9). A file that does not
    /// open is logged and skipped.
    pub fn open_dir(dir: &Path, seed: impl Fn() -> u64) -> io::Result<Host> {
        Self::open_dir_keys(dir, seed, None)
    }

    /// [`Host::open_dir`] with a key file (SEC-04): an encrypted file
    /// opens with its saved password; without one it stays closed until
    /// an administrator opens it with its password.
    pub fn open_dir_keys(
        dir: &Path,
        seed: impl Fn() -> u64,
        keys: Option<&Path>,
    ) -> io::Result<Host> {
        let mut files = Vec::new();
        // Uploads left by sessions of an earlier run (containers.md §6).
        crate::http::remove_uploads(dir, None);
        for (name, mut state) in scan(dir)? {
            let path = dir.join(&name);
            let first = head(&path).unwrap_or_default();
            let mut ear = None;
            let opened = if fmp12::ear::is_encrypted(&first) {
                let saved = keys.and_then(|k| keys::get(k, &name));
                let st = match saved.as_deref().map(|p| Store::open_with(&path, Some(p))) {
                    Some(Ok(st)) => Some(st),
                    Some(Err(e)) => {
                        eprintln!("database {name:?}: encrypted, saved password refused: {e}");
                        None
                    }
                    None => {
                        eprintln!(
                            "database {name:?}: encrypted, closed until opened with its encryption password"
                        );
                        None
                    }
                };
                ear = Some(Ear {
                    hint: fmp12::ear::hint(&first).unwrap_or_default(),
                    loaded: st.is_some().into(),
                });
                match st {
                    Some(st) => Ok(st),
                    None => {
                        state = FileState::Closed;
                        Store::locked(&path)
                    }
                }
            } else {
                Store::open(&path)
            };
            match opened {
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
                        ear,
                    })
                }
                Err(e) => eprintln!("database {name:?}: not hosted: {e}"),
            }
        }
        Ok(Host {
            dir: dir.to_path_buf(),
            files,
            ear_keys: keys.map(Path::to_path_buf),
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

    /// Encrypted and not opened with its password yet (SEC-04).
    pub fn needs_key(&self) -> bool {
        use std::sync::atomic::Ordering;
        self.ear
            .as_ref()
            .is_some_and(|e| !e.loaded.load(Ordering::Relaxed))
    }

    /// Opens the encrypted file with `password` (SEC-04), read again from
    /// disk. The password is never logged.
    pub fn unlock(&self, password: &str) -> Result<(), String> {
        use std::sync::atomic::Ordering;
        let Some(ear) = &self.ear else {
            return Ok(());
        };
        let mut st = self.store.lock().map_err(|_| "store lock poisoned")?;
        let new = Store::open_with(&st.path, Some(password))?;
        if !new.is_encrypted() {
            return Err("the file is no longer encrypted".into());
        }
        *st = new;
        if let Ok(mut db) = self.db.lock() {
            *db = None;
        }
        ear.loaded.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// Drops the decrypted file of a closed encrypted file (SEC-04): it
    /// needs its password again to open.
    pub fn forget_key(&self) {
        use std::sync::atomic::Ordering;
        let Some(ear) = &self.ear else { return };
        let Ok(mut st) = self.store.lock() else {
            return;
        };
        if let Ok(locked) = Store::locked(&st.path) {
            *st = locked;
            if let Ok(mut db) = self.db.lock() {
                *db = None;
            }
            ear.loaded.store(false, Ordering::Relaxed);
        }
    }

    /// An administrator action (HOST-01): the new state, `None` when not
    /// offered in the current one, or for an encrypted file not opened
    /// with its password (SEC-04).
    pub fn act(&self, action: Action) -> Option<FileState> {
        if action == Action::Open && self.needs_key() {
            return None;
        }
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
