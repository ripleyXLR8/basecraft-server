//! Backups of hosted files (HOST-02, docs/admin/backups.md).
//!
//! A run writes every file into `<root>/<label>_<YYYY-MM-DD>_<HHMM>_InProgress/`,
//! then renames the folder without the suffix. A hosted file is copied
//! while its store lock is held, so no commit lands half-way through the
//! copy: the copy is the file as of its last commit. Its external
//! container folder (`RC_Data_FMS/<file>/`) is copied under the same lock.
//!
//! Every write and delete of a run stays inside `root`: the label cannot
//! name another folder, and rotation only removes folders of `root` whose
//! name is `<label>_<date>_<time>[_n]`, and that hold no file's only copy.

use fmp12::ear::Encryption;
use std::io;
use std::path::{Path, PathBuf};

use crate::hosting::{FileState, Host};

/// What a run does besides the copy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Options {
    /// Runs of this label to keep, this one included; 0 keeps them all. An
    /// older run with the last copy of a file stays too.
    pub keep: usize,
    /// Reopen each copy and run the consistency check on it.
    pub verify: bool,
    /// Also write a clone (no records) of each file into `Clones/`.
    pub clone: bool,
}

#[derive(Debug, Default)]
pub struct Report {
    /// The run's folder.
    pub dir: PathBuf,
    /// The files copied.
    pub files: Vec<String>,
    /// Files whose copy did not pass the check (with `verify`) or could not
    /// be cloned (with `clone`).
    pub failed: Vec<String>,
    /// Older runs removed by rotation.
    pub removed: Vec<PathBuf>,
}

/// A label is a folder name prefix: letters, digits, space, `-`, `_`, `.`;
/// no separators, not starting with a dot.
pub fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && !label.starts_with('.')
        && label.len() <= 100
        && label
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
}

/// Backs up the open and paused files of `host` (all of them, or those
/// named in `only`, by name with or without the extension).
pub fn hosted(
    host: &Host,
    root: &Path,
    label: &str,
    only: &[String],
    opts: Options,
) -> Result<Report, String> {
    use std::sync::atomic::Ordering::SeqCst;
    // One backup of hosted files at a time (scheduled, console and
    // progressive share `backing_up` and `cancel`): a second one waits.
    let _one = host.backup_lock.lock().unwrap_or_else(|e| e.into_inner());
    host.backing_up.store(true, SeqCst);
    let r = run(root, &host.dir, label, opts, |dir, prev| {
        clear_unfinished(dir, label);
        let mut names = Vec::new();
        for f in &host.files {
            if host.cancel.load(SeqCst) {
                return Err(io::Error::other("cancelled"));
            }
            let wanted = only.is_empty()
                || only
                    .iter()
                    .any(|o| host.by_name(o).is_some_and(|h| h.id == f.id));
            if !wanted || f.state() == FileState::Closed {
                continue;
            }
            let st = f
                .lock_store()
                .map_err(|_| io::Error::other("store lock poisoned"))?;
            // An encrypted file is copied as it is on disk, encrypted
            // (SEC-04); the disk and the store agree under the lock.
            let enc = st.file.encryption().cloned();
            if enc.is_some() {
                copy_one(dir, prev, &f.dir, &f.name, &std::fs::read(&st.path)?)?;
            } else {
                copy_one(dir, prev, &f.dir, &f.name, st.file.bytes())?;
            }
            drop(st);
            names.push((f.name.clone(), enc));
        }
        // Verify and clone come after the copies: a cancel stops there too.
        if host.cancel.load(SeqCst) {
            return Err(io::Error::other("cancelled"));
        }
        Ok(names)
    });
    host.backing_up.store(false, SeqCst);
    host.cancel.store(false, SeqCst);
    r
}

/// Progressive backup (HOST-02, public Claris documentation): every
/// `interval`, the hosted files go into `<root>/Progressive_<date>_<time>`,
/// unchanged files as hard links to the previous copy, and only the newest
/// copy stays; the one being written is `…_InProgress` meanwhile, so there
/// are at most two, and the last copy of a file closed since.
// ponytail: whole changed files are copied, not the changed blocks.
pub fn progressive(host: &Host, root: &Path) -> Result<Report, String> {
    let opts = Options {
        keep: 1,
        ..Options::default()
    };
    hosted(host, root, PROGRESSIVE, &[], opts)
}

/// The label of progressive backup folders.
pub const PROGRESSIVE: &str = "Progressive";

/// Backs up the `.fmp12` files of `dbdir` as they are on disk (the server
/// not running, or for files it does not host).
pub fn offline(dbdir: &Path, root: &Path, label: &str, opts: Options) -> Result<Report, String> {
    run(root, dbdir, label, opts, |dir, prev| {
        let mut names = Vec::new();
        for (name, _) in crate::hosting::scan(dbdir)? {
            let bytes = std::fs::read(dbdir.join(&name))?;
            copy_one(dir, prev, dbdir, &name, &bytes)?;
            names.push((name, None));
        }
        Ok(names)
    })
}

/// Writes `bytes` as `dir/name`, a hard link to the previous run's copy
/// when it is the same, and copies the file's container folder.
fn copy_one(
    dir: &Path,
    prev: Option<&Path>,
    dbdir: &Path,
    name: &str,
    bytes: &[u8],
) -> io::Result<()> {
    let to = dir.join(name);
    let same = prev
        .map(|p| p.join(name))
        .filter(|p| std::fs::read(p).is_ok_and(|b| b == bytes));
    match same {
        Some(p) if std::fs::hard_link(&p, &to).is_ok() => {}
        _ => std::fs::write(&to, bytes)?,
    }
    let rc = crate::containers::hosting_dir(&dbdir.join(name));
    if rc.is_dir() {
        let stem = rc.file_name().unwrap_or_default();
        // ponytail: container files are copied every run; hard-link them
        // like the database files if backup folders grow too large.
        copy_tree(&rc, &dir.join("RC_Data_FMS").join(stem))?;
    }
    Ok(())
}

fn copy_tree(from: &Path, to: &Path) -> io::Result<()> {
    std::fs::create_dir_all(to)?;
    for e in std::fs::read_dir(from)? {
        let e = e?;
        let t = e.file_type()?;
        if t.is_dir() {
            copy_tree(&e.path(), &to.join(e.file_name()))?;
        } else if t.is_file() {
            // Not fs::copy: the copy must be open for writing to be flushed.
            let mut from = std::fs::File::open(e.path())?;
            let mut copy = std::fs::File::create(to.join(e.file_name()))?;
            io::copy(&mut from, &mut copy)?;
            copy.sync_all()?;
            copy.set_permissions(from.metadata()?.permissions())?;
        }
    }
    Ok(())
}

/// Removes the `_InProgress` folders of `label` beside `current` begun two
/// days ago or more, by their names: runs cut short by a crash or a power
/// cut. A later one may be a run of another process (the command line,
/// another server) still being written.
fn clear_unfinished(current: &Path, label: &str) {
    let Some(root) = current.parent() else { return };
    let today = crate::schedule::LocalTime::now().serial.div_euclid(1440);
    for e in std::fs::read_dir(root).into_iter().flatten().flatten() {
        let unfinished = e
            .file_name()
            .to_str()
            .and_then(|n| n.strip_suffix("_InProgress"))
            .filter(|n| is_run_of(n, label))
            .and_then(|n| crate::schedule::epoch_day(n.get(label.len() + 1..label.len() + 11)?))
            .is_some_and(|day| day + 2 <= today);
        if unfinished
            && e.path() != current
            && let Err(e) = remove_run(root, &e.path())
        {
            eprintln!("backup: unfinished run not removed: {e}");
        }
    }
}

/// Local date and time now as `YYYY-MM-DD_HHMM`.
pub fn stamp() -> String {
    let t = crate::schedule::LocalTime::now();
    format!(
        "{:04}-{:02}-{:02}_{:02}{:02}",
        t.year,
        t.month,
        t.day,
        t.minute / 60,
        t.minute % 60
    )
}

/// `<label>_<YYYY-MM-DD>_<HHMM>` with an optional `_n`.
fn is_run_of(name: &str, label: &str) -> bool {
    let Some(rest) = name.strip_prefix(label).and_then(|r| r.strip_prefix('_')) else {
        return false;
    };
    let b = rest.as_bytes();
    let digits =
        |r: std::ops::Range<usize>| b.get(r).is_some_and(|d| d.iter().all(u8::is_ascii_digit));
    b.len() >= 15
        && digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10)
        && b[10] == b'_'
        && digits(11..15)
        && (b.len() == 15 || (b[15] == b'_' && b.len() > 16 && digits(16..b.len())))
}

/// The runs of `label` in `root`, oldest first: by the time the folder was
/// last written, then by name. Names alone hold local time, which goes back
/// when daylight saving ends.
fn runs(root: &Path, label: &str) -> Vec<PathBuf> {
    let mut v: Vec<(std::time::SystemTime, String, PathBuf)> = std::fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| {
            let n = e.file_name().into_string().ok()?;
            let at = e.metadata().and_then(|m| m.modified()).ok()?;
            is_run_of(&n, label).then(|| (at, n, e.path()))
        })
        .collect();
    // `_n` runs sort after the first run of the same minute.
    v.sort_by_key(|(at, n, _)| (*at, n[..label.len() + 16].to_string(), n.len(), n.clone()));
    v.into_iter().map(|(_, _, p)| p).collect()
}

/// The `.fmp12` files in the run `dir`.
fn copies(dir: &Path) -> Vec<String> {
    let files = crate::hosting::scan(dir).unwrap_or_default();
    files.into_iter().map(|(n, _)| n).collect()
}

/// Removes `dir` only if it is a real folder (not a link) directly in
/// `root`.
fn remove_run(root: &Path, dir: &Path) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(dir)?;
    let parent = dir.parent().map(std::fs::canonicalize).transpose()?;
    if !meta.is_dir() || meta.file_type().is_symlink() || parent.as_deref() != Some(root) {
        return Err(io::Error::other(format!(
            "{} is not a backup folder of {}",
            dir.display(),
            root.display()
        )));
    }
    std::fs::remove_dir_all(dir)
}

fn run(
    root: &Path,
    dbdir: &Path,
    label: &str,
    opts: Options,
    copy: impl FnOnce(&Path, Option<&Path>) -> io::Result<Vec<(String, Option<Encryption>)>>,
) -> Result<Report, String> {
    if !valid_label(label) {
        return Err(format!("{label:?} is not a valid backup name"));
    }
    // FileMaker Server's rule: neither folder inside the other. Checked
    // before the folder is made, then again with links resolved.
    let nested = |a: &Path, b: &Path| a.starts_with(b) || b.starts_with(a);
    let refused =
        || "the backup folder and the database folder may not contain each other".to_string();
    if let (Ok(r), Ok(d)) = (std::path::absolute(root), std::path::absolute(dbdir))
        && nested(&r, &d)
    {
        return Err(refused());
    }
    std::fs::create_dir_all(root).map_err(|e| format!("{}: {e}", root.display()))?;
    // Reported paths as the caller gave the folder.
    let given = root;
    let root = std::fs::canonicalize(root).map_err(|e| format!("{}: {e}", root.display()))?;
    if std::fs::canonicalize(dbdir).is_ok_and(|d| nested(&root, &d)) {
        return Err(refused());
    }
    let base = format!("{label}_{}", stamp());
    let name = (1..)
        .map(|n| {
            if n == 1 {
                base.clone()
            } else {
                format!("{base}_{n}")
            }
        })
        .find(|n| !root.join(n).exists() && !root.join(format!("{n}_InProgress")).exists())
        .unwrap_or(base);
    let dir = root.join(&name);
    let tmp = root.join(format!("{name}_InProgress"));
    let prev = runs(&root, label).pop();
    std::fs::create_dir(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    let files = match copy(&tmp, prev.as_deref()) {
        Ok(f) => f,
        Err(e) => {
            let _ = remove_run(&root, &tmp);
            return Err(format!("backup {name}: {e}"));
        }
    };
    // A run without a file is no backup: rotation must not trade good
    // runs for it (every file closed, the server stopped).
    if files.is_empty() {
        let _ = remove_run(&root, &tmp);
        return Err(format!("backup {name}: no open databases to back up"));
    }
    let mut report = Report {
        files: files.iter().map(|(f, _)| f.clone()).collect(),
        ..Report::default()
    };
    // Every copy can be read back, and with `verify` passes the check.
    let mut good = true;
    for (f, enc) in &files {
        let to = tmp.join(f);
        // On the disk before an older run is removed.
        let synced = std::fs::OpenOptions::new()
            .append(true)
            .open(&to)
            .and_then(|h| h.sync_all());
        let bytes = match synced.and_then(|()| std::fs::read(&to)) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("backup: {f}: {e}");
                good = false;
                report.failed.push(f.clone());
                continue;
            }
        };
        // An encrypted copy is checked and cloned decrypted (SEC-04).
        let plain = match (enc, fmp12::ear::is_encrypted(&bytes)) {
            (Some(e), true) => fmp12::ear::decrypt(&bytes, e).ok(),
            (None, true) => None,
            _ => Some(bytes),
        };
        if opts.verify && !plain.as_deref().is_some_and(verify) {
            good = false;
            report.failed.push(f.clone());
        }
        if opts.clone
            && let Err(e) = clone_into(&tmp.join("Clones"), f, plain.as_deref(), enc.as_ref())
        {
            // The copy itself stays.
            eprintln!("backup: no clone of {f}: {e}");
            if !report.failed.contains(f) {
                report.failed.push(f.clone());
            }
        }
    }
    if let Err(e) = std::fs::rename(&tmp, &dir) {
        let _ = remove_run(&root, &tmp);
        return Err(format!("{}: {e}", dir.display()));
    }
    report.dir = given.join(&name);
    // A run with a bad copy never pushes out an older one, which may be the
    // last good one. Nor does a good run without some file (closed now): the
    // newest good copy of each file stays.
    if opts.keep > 0 && good {
        let mut all = runs(&root, label);
        all.retain(|d| *d != dir);
        let mut kept: std::collections::BTreeSet<String> = report.files.iter().cloned().collect();
        for (i, old) in all.iter().rev().enumerate() {
            let only: Vec<String> = copies(old)
                .into_iter()
                .filter(|f| !kept.contains(f))
                .collect();
            if i + 1 < opts.keep || !only.is_empty() {
                // A copy that fails the check does not stand for an older
                // one; an encrypted one cannot be checked here.
                kept.extend(only.into_iter().filter(|f| {
                    !opts.verify
                        || std::fs::read(old.join(f))
                            .is_ok_and(|b| fmp12::ear::is_encrypted(&b) || verify(&b))
                }));
                continue;
            }
            match remove_run(&root, old) {
                Ok(()) => report
                    .removed
                    .push(given.join(old.file_name().unwrap_or_default())),
                Err(e) => eprintln!("backup rotation: {e}"),
            }
        }
    }
    Ok(report)
}

/// Writes a clone (no records) of the copy `plain` as `dir/name`, encrypted
/// again when the file is; nothing is left when it fails.
fn clone_into(
    dir: &Path,
    name: &str,
    plain: Option<&[u8]>,
    enc: Option<&Encryption>,
) -> Result<(), String> {
    let plain = plain.ok_or("encrypted and not open")?;
    let c = fmstore::copies::save_copy(plain, fmstore::copies::CopyKind::Clone)
        .map_err(|e| e.to_string())?;
    let c = match enc {
        Some(e) => fmp12::ear::encrypt(&c, e).map_err(|x| x.to_string())?,
        None => c,
    };
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let to = dir.join(name);
    let written = std::fs::File::create(&to).and_then(|mut f| {
        io::Write::write_all(&mut f, &c)?;
        f.sync_all()
    });
    written.map_err(|e| {
        let _ = std::fs::remove_file(&to);
        e.to_string()
    })
}

/// The copy opens with BaseCraft's reader and passes the consistency
/// check.
pub fn verify(bytes: &[u8]) -> bool {
    fmstore::recover::check(bytes).ok() && fmp12::File::from_bytes(bytes.to_vec()).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_names() {
        assert!(is_run_of("Daily_2026-12-04_0000", "Daily"));
        assert!(is_run_of("Daily_2026-12-04_0000_2", "Daily"));
        assert!(!is_run_of("Daily_2026-12-04_0000_InProgress", "Daily"));
        assert!(!is_run_of("Daily_2026-12-04_0000_", "Daily"));
        assert!(!is_run_of("Daily2_2026-12-04_0000", "Daily"));
        assert!(!is_run_of("Daily_notes", "Daily"));
        for bad in ["", "..", "../x", "a/b", "a\\b", ".hidden", "C:x"] {
            assert!(!valid_label(bad), "{bad}");
        }
        assert!(valid_label("Daily backup-1.v2"));
    }
}
