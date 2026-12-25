//! Hosted file states and administrator actions (HOST-01).

use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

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
    /// The database folder it is in (the main one or an additional one).
    pub dir: std::path::PathBuf,
    /// Quoted in every command header once the file is open (`OPEN_FILE`).
    pub id: u32,
    /// The `OPEN_FILE` value the LOGIN key mixes in (authentication.md §3.2).
    pub open_value: u32,
    /// The `OPEN_FILE` reply's u64 (commands.md, `0x4E`).
    pub ident: u64,
    pub state: Mutex<FileState>,
    /// Times it was closed: a script run that sees another count than at
    /// its start saves nothing, the file opened again or not.
    pub(crate) closings: Arc<std::sync::atomic::AtomicU64>,
    /// One writer per file: every read and write goes through this lock.
    pub store: Mutex<Store>,
    /// The file loaded for server scripts and the Data API, kept in step
    /// with the store (`scripts::transact`); `None` until first used.
    /// Lock order: this one before the store, never while holding it.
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
        crate::certs::write_private(path, &text)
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

    /// Keeps the first `n` files found at start (`general.maxFiles`).
    pub fn truncate(&mut self, n: usize) {
        self.first.truncate(n);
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
    /// Most FileMaker Pro clients logged in at once (0: no limit, SEC-01);
    /// the Admin API changes it while the server runs (ADM-01).
    pub max_clients: std::sync::atomic::AtomicUsize,
    /// Saved encryption passwords (`--ear-keys`, SEC-04).
    pub ear_keys: Option<std::path::PathBuf>,
    /// Failed logins on port 5003 and the Data API (NET-04).
    pub lockout: crate::lockout::Lockout,
    /// A backup of hosted files is running (HOST-02).
    pub backing_up: std::sync::atomic::AtomicBool,
    /// Asked to stop the running backup (HOST-02, `Host::cancel_backup`).
    pub cancel: std::sync::atomic::AtomicBool,
    /// Held by the running backup of hosted files: one at a time.
    pub backup_lock: Mutex<()>,
    /// Held by [`Host::rescan`]: two rescans never add the same file twice.
    rescan_lock: Mutex<()>,
    /// `general.maxPSOS` + 1 (ADM-01); 0: not set, no limit.
    psos_cap: std::sync::atomic::AtomicUsize,
    /// Perform Script on Server runs going on now.
    pub psos_running: std::sync::atomic::AtomicUsize,
    /// `security.requireSecureDB` (ADM-01): only files whose full access
    /// accounts all have a password are opened.
    pub require_password: std::sync::atomic::AtomicBool,
    /// `security.denyGuestAndAutoLogin` (SEC-01): [Guest] cannot sign in
    /// and files set to log in automatically are not opened.
    pub deny_guest: std::sync::atomic::AtomicBool,
}

/// The files open when the server last ran
/// (`general.onlyOpenLastOpenedDatabases`, ADM-01), from `path`; `None`
/// when it was never written or does not read.
pub fn read_open_list(path: &Path) -> Option<Vec<String>> {
    let j: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    Some(
        j["open"]
            .as_array()?
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
    )
}

/// Writes the names of the open files to `path` (through a temporary
/// file).
pub fn write_open_list(path: &Path, names: &[String]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(
        &tmp,
        serde_json::json!({ "open": names }).to_string()
            + "
",
    )?;
    std::fs::rename(&tmp, path)
}

/// Every active account with full access needs a password to log in:
/// not the guest, not a FileMaker account with an empty password
/// (external accounts are checked by their identity provider).
pub fn password_protected(sec: &fmp12::security::Security) -> bool {
    sec.accounts
        .iter()
        .filter(|a| a.active && sec.set(a.privilege_set).is_some_and(|s| s.full_access()))
        .all(|a| !a.is_guest() && (a.kind != 0 || !a.check_password("")))
}

/// One Perform Script on Server run, counted while it lives.
pub struct PsosRun<'a>(&'a std::sync::atomic::AtomicUsize);

impl Drop for PsosRun<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Host {
    /// Sets the most Perform Script on Server runs at once
    /// (`general.maxPSOS`; 0 refuses them all).
    pub fn set_max_psos(&self, n: usize) {
        self.psos_cap
            .store(n.saturating_add(1), std::sync::atomic::Ordering::Relaxed);
    }

    /// At start (ADM-01): files not in `last_open` (when given), and
    /// files [`Host::admits`] refuses, start closed.
    pub fn start_states(&self, last_open: Option<&[String]>) {
        for f in &self.files {
            if f.state() == FileState::Closed {
                continue;
            }
            let not_last = last_open.is_some_and(|l| !l.contains(&f.name));
            if not_last {
                crate::logs::event(
                    crate::logs::INFO,
                    0,
                    &format!(
                        "Database \"{}\" not opened: it was not open when the server last ran.",
                        f.name
                    ),
                );
            }
            if (not_last || !self.admits(f))
                && let Ok(mut s) = f.state.lock()
            {
                *s = FileState::Closed;
            }
        }
    }

    /// The names of the open and paused files.
    pub fn open_names(&self) -> Vec<String> {
        self.files
            .iter()
            .filter(|f| f.state() != FileState::Closed)
            .map(|f| f.name.clone())
            .collect()
    }

    /// False when `security.requireSecureDB` is on and `f` has a full
    /// access account without a password, or when
    /// `security.denyGuestAndAutoLogin` is on and `f` logs in by itself
    /// (File Options › "Log in using"); logged.
    pub fn admits(&self, f: &Hosted) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        let (secure, deny) = (
            self.require_password.load(Relaxed),
            self.deny_guest.load(Relaxed),
        );
        if !secure && !deny {
            return true;
        }
        let Ok(st) = f.lock_store() else {
            return false;
        };
        let why = if secure && !password_protected(&st.security) {
            "a full access account has no password (password-protected databases only)"
        } else if deny && st.security.auto_login.is_some() {
            "it logs in automatically (guest and automatic login denied)"
        } else {
            return true;
        };
        crate::logs::event(
            crate::logs::WARNING,
            0,
            &format!("Database \"{}\" not opened: {why}.", f.name),
        );
        false
    }

    /// Opens `f` (an administrator's open, HOST-01); a file
    /// [`Host::admits`] refuses is closed again.
    pub fn open_file(&self, f: &Hosted) -> Option<FileState> {
        let s = f.act(Action::Open)?;
        if self.admits(f) {
            Some(s)
        } else {
            f.act(Action::Close);
            None
        }
    }

    /// Counts a new Perform Script on Server run; `None` when the limit
    /// is reached.
    pub fn start_psos(&self) -> Option<PsosRun<'_>> {
        use std::sync::atomic::Ordering::SeqCst;
        let cap = self.psos_cap.load(SeqCst);
        self.psos_running
            .try_update(SeqCst, SeqCst, |n| {
                (cap == 0 || n + 1 < cap).then_some(n + 1)
            })
            .ok()?;
        Some(PsosRun(&self.psos_running))
    }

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
        let mut host = Host {
            dir: dir.to_path_buf(),
            ear_keys: keys.map(Path::to_path_buf),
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
            let keys = self.ear_keys.as_deref();
            if let Some(f) = Hosted::load(dir, &name, id, state, &seed, keys) {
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
                let (state, keys) = (FileState::Closed, self.ear_keys.as_deref());
                if let Some(f) = Hosted::load(dir, &name, id, state, &crate::random_u64, keys) {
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
        let posts: Vec<_> = subs
            .iter()
            .filter(|s| s.file == file && s.owner != owner)
            .map(|s| (s.outbox.clone(), msg(s)))
            .collect();
        drop(subs);
        for (outbox, m) in posts {
            outbox.post(&m);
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
    /// Reads `dir/name`; `None` (logged) when it does not open. An
    /// encrypted file opens with its password saved in `keys` (SEC-04),
    /// else it stays closed.
    fn load(
        dir: &Path,
        name: &str,
        id: u32,
        mut state: FileState,
        seed: &impl Fn() -> u64,
        keys: Option<&Path>,
    ) -> Option<Hosted> {
        let path = dir.join(name);
        let first = head(&path).unwrap_or_default();
        let mut ear = None;
        let opened = if fmp12::ear::is_encrypted(&first) {
            let saved = keys.and_then(|k| keys::get(k, name));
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
        let store = match opened {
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
            crate::logs::event(
                crate::logs::INFO,
                418,
                &format!("Opening database \"{name}\"..."),
            );
            crate::logs::event(crate::logs::INFO, 184, &event_text(184, name));
        }
        Some(Hosted {
            name: name.to_string(),
            dir: dir.to_path_buf(),
            id,
            open_value: seed() as u32,
            ident: identity(name, store.file_value),
            state: Mutex::new(state),
            closings: Default::default(),
            store: Mutex::new(store),
            db: Mutex::new(None),
            removed: Default::default(),
            ear,
        })
    }

    /// The store, locked; the time waited is counted to the call running
    /// on this thread (`Stats.log`'s wait time). After a panic of the thread
    /// that held it, its entries are read again from the file last saved.
    pub fn lock_store(&self) -> std::sync::LockResult<std::sync::MutexGuard<'_, Store>> {
        let t = std::time::Instant::now();
        let g = self.store.lock().or_else(|e| {
            let mut st = e.into_inner();
            eprintln!("database {:?}: read again after a panic", self.name);
            if let Err(e) = st.recover() {
                eprintln!("database {:?}: not read again: {e}", self.name);
                return Err(std::sync::PoisonError::new(st));
            }
            self.store.clear_poison();
            Ok(st)
        });
        crate::logs::waited(t.elapsed());
        g
    }

    /// The store, locked for a change: `None` unless the file is open. The
    /// state is read under the lock, so nothing is written any more once
    /// [`Hosted::act`] has paused or closed the file.
    pub fn lock_for_write(&self) -> Option<std::sync::MutexGuard<'_, Store>> {
        let st = self.lock_store().ok()?;
        (self.state() == FileState::Open).then_some(st)
    }

    /// The shared database, locked; loaded again after a panic of the
    /// thread that held it.
    pub fn lock_db(&self) -> std::sync::MutexGuard<'_, Option<engine::Database>> {
        self.db.lock().unwrap_or_else(|e| {
            self.db.clear_poison();
            let mut db = e.into_inner();
            *db = None;
            db
        })
    }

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
        let mut db = self.lock_db();
        let mut st = self.lock_store().map_err(|_| "store lock poisoned")?;
        let new = Store::open_with(&st.path, Some(password))?;
        if !new.is_encrypted() {
            return Err("the file is no longer encrypted".into());
        }
        // Opened by another administrator while this one waited: the store
        // in use, with its locks, stays.
        if self.state() != FileState::Closed && !self.needs_key() {
            return Ok(());
        }
        *st = new;
        *db = None;
        ear.loaded.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// Drops the decrypted file of a closed encrypted file (SEC-04): it
    /// needs its password again to open. Waits for the script running on
    /// it, which ends before its next step.
    pub fn forget_key(&self) {
        use std::sync::atomic::Ordering;
        let Some(ear) = &self.ear else { return };
        let mut db = self.lock_db();
        let Ok(mut st) = self.lock_store() else {
            return;
        };
        if let Ok(locked) = Store::locked(&st.path) {
            *st = locked;
            *db = None;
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
        // Opening reads the file from disk again: it may have been
        // replaced while closed. A file that no longer opens stays closed.
        // An encrypted file was read again by [`Hosted::unlock`].
        // (The store is locked before the state elsewhere: not inside it.)
        let mut opening = None;
        if action == Action::Open && self.ear.is_none() {
            self.state().apply(action)?;
            // A server script still running has ended before the file it
            // read is replaced.
            let mut db = self.lock_db();
            let mut st = self.lock_store().ok()?;
            // Another administrator may have opened it meanwhile.
            self.state().apply(action)?;
            match Store::open(&st.path) {
                Ok(fresh) => *st = fresh,
                Err(e) => {
                    eprintln!("database {:?}: not opened: {e}", self.name);
                    return None;
                }
            }
            *db = None;
            // Kept until the state says open.
            opening = Some((db, st));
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
        if action == Action::Close {
            self.closings
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        drop(s);
        drop(opening);
        // A write under way ends before the action does; none starts after.
        if matches!(action, Action::Pause | Action::Close) {
            drop(self.lock_store());
        }
        Some(new)
    }
}

/// The `OPEN_FILE` u64 (client-cache.md §4): the same for a file across
/// restarts, another for another file, since FileMaker Pro names its
/// cache after it. FNV-1a of the name and the file's `[2]` key 254.
pub fn identity(name: &str, file_value: u32) -> u64 {
    name.bytes()
        .chain(file_value.to_be_bytes())
        .fold(0xcbf2_9ce4_8422_2325, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NET-16: the `OPEN_FILE` identity is the same at every start and
    /// differs between files.
    #[test]
    fn identity_is_stable_per_file() {
        assert_eq!(identity("BCTest.fmp12", 7), identity("BCTest.fmp12", 7));
        assert_ne!(identity("BCTest.fmp12", 7), identity("BCTest.fmp12", 8));
        assert_ne!(identity("BCTest.fmp12", 7), identity("Other.fmp12", 7));
    }

    /// An Open that waited while another one opened the file leaves the
    /// store in use, with its locks, alone.
    #[test]
    fn second_open_keeps_the_locks() {
        let dir = std::env::temp_dir().join(format!("bcs-reopen-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        let b = fmp12::schema_edit::new_file("Test").unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(dir.join("Test.fmp12"), b).unwrap_or_else(|e| panic!("{e}"));
        let host = Host::open_dir(&dir, || 1).unwrap_or_else(|e| panic!("{e}"));
        let f = &host.files[0];
        assert!(f.act(Action::Close).is_some());
        std::thread::scope(|s| {
            let script = f.lock_db();
            let second = s.spawn(|| f.act(Action::Open));
            std::thread::sleep(std::time::Duration::from_millis(300));
            *f.state.lock().unwrap_or_else(|e| panic!("{e}")) = FileState::Open;
            if let Ok(mut st) = f.lock_store() {
                st.locks.insert(vec![vec![8]], (7, 9));
            }
            drop(script);
            assert!(matches!(second.join(), Ok(None)));
        });
        let kept = f.lock_store().map(|st| st.locks.len());
        assert_eq!(kept.unwrap_or_default(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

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
