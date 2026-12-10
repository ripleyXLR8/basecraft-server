//! File tools (ADM-04, docs/admin/tools.md): the operations of FileMaker
//! Server's developer tool, as the public Claris documentation lists them,
//! on closed `.fmp12` files, with BaseCraft's `fmp12` and `fmstore`.
//!
//! Every command that reads or writes a file's contents logs in with an
//! account of the file that has full access; only `--recover` and
//! `--checkConsistency` do without, as in the public reference: they never
//! change the source and the recovered file keeps its accounts and its
//! encryption. An encrypted file needs its encryption password as well.
//! Passwords are never printed.

use std::collections::{BTreeMap, HashMap};
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use fmp12::security::{Security, Session};
use fmstore::copies::CopyKind;
use fmstore::tree::ItemKind;

/// An account of the file: name and password, as the user gave them.
#[derive(Debug, Clone, Default)]
pub struct Login {
    pub user: String,
    pub password: String,
}

/// The file at `path`, decrypted with `key` when it is encrypted.
pub fn open(path: &Path, key: Option<&str>) -> Result<fmp12::File, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let f = if fmstore::ear::is_encrypted(&bytes) {
        let Some(k) = key else {
            return Err(format!(
                "{} is encrypted: give its encryption password with -encryption_key",
                path.display()
            ));
        };
        fmp12::File::from_encrypted_bytes(bytes, k)
    } else {
        fmp12::File::from_bytes(bytes)
    };
    f.map_err(|e| format!("{}: {e}", path.display()))
}

/// Logs in with `login`; refused unless its privilege set has full access.
pub fn full_access(file: &fmp12::File, login: &Login) -> Result<Session, String> {
    let sec = Security::load(file).map_err(|e| format!("accounts: {e}"))?;
    let s = sec
        .login(&login.user, &login.password)
        .map_err(|e| format!("account {:?}: {e}", login.user))?;
    if !s.full_access() {
        return Err(format!(
            "account {:?} does not have full access",
            login.user
        ));
    }
    Ok(s)
}

/// Writes `bytes` as `dest` through a temporary file; an existing `dest`
/// only with `force`. The source itself is never a target.
fn write_new(src: Option<&Path>, dest: &Path, bytes: &[u8], force: bool) -> Result<(), String> {
    if let (Some(s), Ok(d)) = (src, std::fs::canonicalize(dest))
        && std::fs::canonicalize(s).is_ok_and(|s| s == d)
    {
        return Err(format!("{} is the source file", dest.display()));
    }
    if dest.exists() && !force {
        return Err(format!("{} exists (use -force)", dest.display()));
    }
    write_atomic(dest, bytes)
}

fn write_atomic(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut tmp = dest.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    std::fs::write(&tmp, bytes)
        .and_then(|()| std::fs::rename(&tmp, dest))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("{}: {e}", dest.display())
        })
}

/// `<folder>/<stem> <suffix>.fmp12`, next to `src`.
pub fn default_target(src: &Path, suffix: &str) -> PathBuf {
    let stem = src.file_stem().unwrap_or_default().to_string_lossy();
    src.with_file_name(format!("{stem} {suffix}.fmp12"))
}

/// `--copy`, `--copyCompress`, `--clone`, `--copySelfContained`: the copy
/// keeps the source's encryption (new page IVs, same password).
pub fn copy(
    src: &Path,
    login: &Login,
    key: Option<&str>,
    kind: CopyKind,
    dest: &Path,
    force: bool,
) -> Result<(), String> {
    let f = open(src, key)?;
    full_access(&f, login)?;
    let plain = match kind {
        CopyKind::SelfContained => {
            let dir = src.parent().unwrap_or(Path::new(".")).to_path_buf();
            fmstore::copies::self_contained_copy(f.bytes(), &fmstore::containers::DirDisk(dir))
                .map_err(|e| e.to_string())?
        }
        k => fmstore::copies::save_copy(f.bytes(), k).map_err(|e| e.to_string())?,
    };
    let out = f.to_disk(plain).map_err(|e| e.to_string())?;
    write_new(Some(src), dest, &out, force)
}

/// The new encryption of `--enableEncryption`.
#[derive(Debug, Clone, Default)]
pub struct NewKey {
    pub passcode: String,
    pub shared_id: String,
    pub hint: String,
}

/// `--enableEncryption`: an encrypted copy of `src`. An encrypted source
/// (opened with `key`) gets the new password: that changes the encryption.
pub fn enable_encryption(
    src: &Path,
    login: &Login,
    key: Option<&str>,
    new: &NewKey,
    dest: &Path,
    force: bool,
) -> Result<(), String> {
    if new.passcode.is_empty() || new.shared_id.is_empty() {
        return Err("-passcode and -sharedID are required".into());
    }
    let mut f = open(src, key)?;
    full_access(&f, login)?;
    let enc = fmp12::new_encryption(&new.passcode, &new.hint, &new.shared_id)
        .map_err(|e| e.to_string())?;
    f.set_encryption(Some(enc));
    let out = f.to_disk(f.bytes().to_vec()).map_err(|e| e.to_string())?;
    write_new(Some(src), dest, &out, force)
}

/// `--removeEncryption`: a plain copy of encrypted `src`.
pub fn remove_encryption(
    src: &Path,
    login: &Login,
    key: Option<&str>,
    dest: &Path,
    force: bool,
) -> Result<(), String> {
    let f = open(src, key)?;
    if !f.is_encrypted() {
        return Err(format!("{} is not encrypted", src.display()));
    }
    full_access(&f, login)?;
    write_new(Some(src), dest, f.bytes(), force)
}

/// `--changeAccountPassword`: the password of `account`, in place.
pub fn change_account_password(
    src: &Path,
    login: &Login,
    key: Option<&str>,
    account: &str,
    new_password: &str,
) -> Result<(), String> {
    let f = open(src, key)?;
    let s = full_access(&f, login)?;
    let mut sec = Security::load(&f).map_err(|e| format!("accounts: {e}"))?;
    let lower = account.to_lowercase();
    let a = sec
        .accounts
        .iter_mut()
        .find(|a| a.name.to_lowercase() == lower)
        .ok_or_else(|| format!("no account {account:?}"))?;
    a.set_password(new_password);
    let plain = fmp12::security::save(&f, &s, &sec).map_err(|e| e.to_string())?;
    let out = f.to_disk(plain).map_err(|e| e.to_string())?;
    write_atomic(src, &out)
}

/// The author written into the account records a tool changes.
fn author(login: &Login) -> fmstore::tables::Author<'_> {
    fmstore::tables::Author {
        user: &login.user,
        account: &login.user,
    }
}

/// `--removeAdminAccess`: a copy of `src` without the accounts whose
/// privilege set has full access, so that nobody can change its design
/// any more. Refused when the guest has full access, or when no active
/// account would be left to open the copy. The source is kept. Returns
/// the accounts removed.
pub fn remove_admin_access(
    src: &Path,
    login: &Login,
    key: Option<&str>,
    dest: &Path,
    force: bool,
) -> Result<Vec<String>, String> {
    let f = open(src, key)?;
    full_access(&f, login)?;
    let sec = Security::load(&f).map_err(|e| format!("accounts: {e}"))?;
    let full =
        |a: &&fmp12::security::Account| sec.set(a.privilege_set).is_some_and(|s| s.full_access());
    if sec
        .accounts
        .iter()
        .filter(full)
        .any(|a| a.is_guest() && a.active)
    {
        return Err(
            "the guest account has full access: give it another privilege set first".into(),
        );
    }
    if !sec.accounts.iter().any(|a| a.active && !full(&a)) {
        return Err("no active account without full access would be left to open the file".into());
    }
    let mut plain = f.bytes().to_vec();
    let mut removed = Vec::new();
    for a in sec.accounts.iter().filter(full).filter(|a| !a.is_guest()) {
        fmstore::accounts::delete_account(&mut plain, a.id, author(login))
            .map_err(|e| format!("account {:?}: {e:?}", a.name))?;
        removed.push(a.name.clone());
    }
    let out = f.to_disk(plain).map_err(|e| e.to_string())?;
    write_new(Some(src), dest, &out, force)?;
    Ok(removed)
}

/// Where the file's UUID is: key `10` of `17/04/01` (16 octets).
fn uuid_path() -> Vec<Vec<u8>> {
    vec![vec![0x17], vec![0x04], vec![0x01]]
}

/// The file's UUID, `8-4-4-4-12` upper-case hex.
pub fn file_uuid(bytes: &[u8]) -> Result<String, String> {
    let v = fmstore::tree::lookup(bytes, &uuid_path(), &[0x10]).map_err(|e| e.to_string())?;
    match fmstore::xmlcopy::uuid_text(v.as_deref()) {
        u if u.is_empty() => Err("the file has no UUID".into()),
        u => Ok(u),
    }
}

/// `--resetFileUUID`: a copy of `src` with a new random file UUID (for a
/// copy that must not pass for the original). The UUID seeds each
/// account record's check, so every account record is written again
/// with its check recomputed; nothing else changes. Returns the new
/// UUID.
pub fn reset_file_uuid(
    src: &Path,
    login: &Login,
    key: Option<&str>,
    dest: &Path,
    force: bool,
) -> Result<String, String> {
    let f = open(src, key)?;
    full_access(&f, login)?;
    let mut plain = f.bytes().to_vec();
    file_uuid(&plain)?;
    let mut uuid = [0u8; 16];
    uuid[..8].copy_from_slice(&crate::random_u64().to_be_bytes());
    uuid[8..].copy_from_slice(&crate::random_u64().to_be_bytes());
    // Version 4, variant 10.
    uuid[6] = uuid[6] & 0x0F | 0x40;
    uuid[8] = uuid[8] & 0x3F | 0x80;
    let mut k = uuid_path();
    k.push(vec![0x10]);
    fmstore::update::put(
        &mut plain,
        fmstore::tree::ItemKey::value(k),
        uuid.to_vec(),
        fmstore::update::Layout::default(),
    )
    .map_err(|e| e.to_string())?;
    let sec = Security::load(&f).map_err(|e| format!("accounts: {e}"))?;
    let t = fmp12::security::Stamp::now(0);
    let now = fmstore::accounts::SetTime {
        year: t.year,
        month: t.month,
        day: t.day,
        seconds: t.seconds,
        micros: 0,
    };
    for a in &sec.accounts {
        fmstore::accounts::change_account(
            &mut plain,
            a.id,
            &fmstore::accounts::AccountChange::default(),
            now,
            author(login),
        )
        .map_err(|e| format!("account {:?}: {e:?}", a.name))?;
    }
    let bad = fmstore::accounts::check_tags(&plain).map_err(|e| format!("{e:?}"))?;
    if !bad.is_empty() {
        return Err(format!("account records {bad:?} do not check"));
    }
    let out = f.to_disk(plain).map_err(|e| e.to_string())?;
    write_new(Some(src), dest, &out, force)?;
    Ok(fmstore::xmlcopy::uuid_text(Some(&uuid)))
}

/// A file's plain image, read as it is on disk (a damaged file need not
/// open), and the decrypted file when it is encrypted, to encrypt the
/// result again.
fn raw(src: &Path, key: Option<&str>) -> Result<(Vec<u8>, Option<fmp12::File>), String> {
    let bytes = std::fs::read(src).map_err(|e| format!("{}: {e}", src.display()))?;
    if !fmstore::ear::is_encrypted(&bytes) {
        return Ok((bytes, None));
    }
    let f = open(src, key)?;
    Ok((f.bytes().to_vec(), Some(f)))
}

/// `--recover`: the source is read, never changed; the recovered file
/// keeps its accounts, and its encryption when it had one.
pub fn recover(
    src: &Path,
    key: Option<&str>,
    opts: &fmstore::recover::Options,
    dest: &Path,
    force: bool,
) -> Result<fmstore::recover::Report, String> {
    let (plain, enc) = raw(src, key)?;
    let name = src.file_name().unwrap_or_default().to_string_lossy();
    let (out, report) =
        fmstore::recover::recover(&name, &plain, opts).map_err(|e| e.to_string())?;
    let out = match enc {
        Some(f) => f.to_disk(out).map_err(|e| e.to_string())?,
        None => out,
    };
    write_new(Some(src), dest, &out, force)?;
    Ok(report)
}

/// `--checkConsistency`.
pub fn check(src: &Path, key: Option<&str>) -> Result<fmstore::recover::CheckReport, String> {
    Ok(fmstore::recover::check(&raw(src, key)?.0))
}

/// `--saveAsXML`: the structure as XML, calculations as text.
pub fn save_as_xml(
    src: &Path,
    login: &Login,
    key: Option<&str>,
    details: bool,
    dest: &Path,
    force: bool,
) -> Result<(), String> {
    let f = open(src, key)?;
    full_access(&f, login)?;
    let db =
        engine::Database::load_as(&f, &login.user, &login.password).map_err(|e| e.to_string())?;
    let names = script::text::Names {
        db: &db,
        scripts: &[],
    };
    let calc = |t: &[u8]| fmp12::calc::decompile(t, 0, &names).unwrap_or_default();
    let file_name = src.file_name().unwrap_or_default().to_string_lossy();
    let o = fmstore::xmlcopy::Options {
        file_name: &file_name,
        include_details: details,
        calc_text: Some(&calc),
        ..Default::default()
    };
    let xml = fmstore::xmlcopy::save_as_xml(f.bytes(), &o).map_err(|e| e.to_string())?;
    write_new(Some(src), dest, xml.as_bytes(), force)
}

/// One field's stored bytes: its values in the records, and its index
/// (keys and record lists).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FieldSize {
    pub name: String,
    pub container: bool,
    pub data: u64,
    pub index: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TableSize {
    pub name: String,
    pub fields: Vec<FieldSize>,
}

impl TableSize {
    /// The record data of the table, container fields left out on request.
    pub fn data(&self, exclude_container: bool) -> u64 {
        self.fields
            .iter()
            .filter(|f| !(exclude_container && f.container))
            .map(|f| f.data)
            .sum()
    }
}

/// Field key → index in [`TableSize::fields`].
type FieldKeys = HashMap<Vec<u8>, usize>;

/// The sizes behind `--querySize` and `--sortBySize`: one pass over the
/// file's items. Record values are `t/05/r/f…`, indexes `t/01/f/…`.
pub fn sizes(file: &fmp12::File) -> Result<Vec<TableSize>, String> {
    let tables = fmp12::schema::tables(file).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    // Table key → (index in out, field key → index in fields).
    let mut keys: HashMap<Vec<u8>, (usize, FieldKeys)> = HashMap::new();
    for t in &tables {
        let mut fk = HashMap::new();
        let mut fields = Vec::new();
        for (id, fld) in &t.fields {
            fk.insert(fmp12::save::path_elem(*id), fields.len());
            fields.push(FieldSize {
                name: fld.name.clone(),
                container: fld.data_type() == fmp12::schema::DataType::Container,
                ..FieldSize::default()
            });
        }
        keys.insert(fmp12::save::path_elem(t.id), (out.len(), fk));
        out.push(TableSize {
            name: t.name.clone(),
            fields,
        });
    }
    for (k, v) in fmstore::tree::scan_items(file.bytes()).map_err(|e| e.to_string())? {
        let p = &k.full;
        if k.kind != ItemKind::Value || p.len() < 3 {
            continue;
        }
        let Some((ti, fk)) = keys.get(&p[0]) else {
            continue;
        };
        let (field, n, index) = match p[1].as_slice() {
            [5] if p.len() >= 4 => (&p[3], v.len(), false),
            [1] => (
                &p[2],
                v.len() + p[3..].iter().map(Vec::len).sum::<usize>(),
                true,
            ),
            _ => continue,
        };
        if let Some(&fi) = fk.get(field) {
            let f = &mut out[*ti].fields[fi];
            *if index { &mut f.index } else { &mut f.data } += n as u64;
        }
    }
    Ok(out)
}

/// `bytes`, `kb`, `mb`, `gb`.
pub fn show_size(n: u64, unit: &str) -> Result<String, String> {
    let div = match unit {
        "bytes" => return Ok(n.to_string()),
        "kb" => 1u64 << 10,
        "mb" => 1 << 20,
        "gb" => 1 << 30,
        u => return Err(format!("unknown size unit {u:?}")),
    };
    Ok(format!("{:.2}", n as f64 / div as f64))
}

/// `--renameFiles`: each file's name with every match of the regular
/// expression `find` replaced by `replace` (`$1`, `${name}`: groups; in
/// the name without its extension), written into
/// `target`; the data sources of every file that named another file of
/// the set follow. Returns (old name, new name).
pub fn rename_files(
    files: &[PathBuf],
    login: &Login,
    key: Option<&str>,
    find: &str,
    replace: &str,
    target: &Path,
    force: bool,
) -> Result<Vec<(String, String)>, String> {
    if find.is_empty() {
        return Err("-regex is required".into());
    }
    let re = regex::Regex::new(find).map_err(|e| format!("-regex {find:?}: {e}"))?;
    let mut renames: BTreeMap<String, String> = BTreeMap::new();
    let mut work = Vec::new();
    for p in files {
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| format!("{}: not a file", p.display()))?;
        let stem = name.strip_suffix(".fmp12").unwrap_or(&name);
        let new_stem = re.replace_all(stem, replace).into_owned();
        if new_stem.is_empty() || new_stem.contains(['/', '\\', ':']) {
            return Err(format!("{name}: the new name {new_stem:?} is not valid"));
        }
        let new = format!("{new_stem}.fmp12");
        if work
            .iter()
            .any(|(_, _, n): &(_, _, String)| n.eq_ignore_ascii_case(&new))
        {
            return Err(format!("two files would be named {new:?}"));
        }
        renames.insert(stem.to_lowercase(), new_stem);
        work.push((p, name, new));
    }
    // A target that is a file of the list would be overwritten before it
    // is read.
    let same = |a: &Path, b: &Path| {
        std::fs::canonicalize(a).is_ok_and(|a| std::fs::canonicalize(b).is_ok_and(|b| a == b))
    };
    for (_, name, new) in &work {
        let to = target.join(new);
        if files.iter().any(|f| same(f, &to)) {
            return Err(format!(
                "{name}: the new name {new:?} is a file of the list"
            ));
        }
    }
    std::fs::create_dir_all(target).map_err(|e| format!("{}: {e}", target.display()))?;
    let mut done = Vec::new();
    for (p, name, new) in work {
        let f = open(p, key)?;
        full_access(&f, login)?;
        let mut plain = f.bytes().to_vec();
        retarget_sources(&mut plain, &renames)?;
        let out = f.to_disk(plain).map_err(|e| e.to_string())?;
        write_new(Some(p), &target.join(&new), &out, force)?;
        done.push((name, new));
    }
    Ok(done)
}

/// Rewrites the file names of the data sources (`20/05/n` key `82`) that
/// name a renamed file: by stem, with or without `.fmp12`, any case.
fn retarget_sources(plain: &mut Vec<u8>, renames: &BTreeMap<String, String>) -> Result<(), String> {
    use fmstore::occurrences::{SOURCES, encode_paths, read_sources};
    let mut changes = fmstore::update::Changes::new();
    for s in read_sources(plain)
        .map_err(|e| e.to_string())?
        .into_values()
    {
        let mut paths = s.paths.clone();
        for p in paths.iter_mut().filter(|p| !p.is_variable()) {
            let (stem, ext) = match p.name.len().checked_sub(6) {
                Some(i)
                    if p.name.is_char_boundary(i) && p.name[i..].eq_ignore_ascii_case(".fmp12") =>
                {
                    (&p.name[..i], &p.name[i..])
                }
                _ => (p.name.as_str(), ""),
            };
            if let Some(n) = renames.get(&stem.to_lowercase()) {
                p.name = format!("{n}{ext}");
            }
        }
        if paths != s.paths {
            let v = encode_paths(&paths).ok_or("a data source path is too long")?;
            let id = fmstore::tables::key_number(s.id).ok_or("bad data source id")?;
            let k = fmstore::tree::ItemKey::value(vec![vec![SOURCES], vec![0x05], id, vec![0x82]]);
            changes.insert(k, Some(v));
        }
    }
    fmstore::update::apply(plain, &changes, fmstore::update::Layout::default())
        .map(|_| ())
        .map_err(|e| e.to_string())
}

// ------------------------------------------------------------------ CLI --

pub const USAGE: &str = "usage: basecraft-server tool <command> <arguments> [options]   (docs/admin/tools.md)
  --copy | --copyCompress | --clone | --copySelfContained  <file> <user> <password> [-t target] [-e key]
  --saveAsXML <file> <user> <password> [-t target] [-e key] [-include_details]
  --enableEncryption <file> <user> <password> -s sharedID -p passcode [-h hint] [-t target] [-e key]
  --removeEncryption <file> <user> <password> -e key [-t target]
  --changeAccountPassword <file> <user> <password> -tu account -np new_password [-e key]
  --recover <file> [-t target] [-e key] [-g rebuild|datablocks|asis] [-i now|later|false]
            [-skipSchema] [-skipStructure] [-keepCaches]
  --checkConsistency <file> [-e key]
  --renameFiles <user> <password> -sl <files...> -rg <regex> [-rt <text>] [-t folder] [-e key]
  --querySize <file> <user> <password> [-tt table [-tf field [-qi]]] [-ec] [-su bytes|kb|mb|gb] [-e key]
  --sortBySize <file> <user> <password> -tt table [-qi] [-qu n] [-ec] [-su unit] [-cf] [-e key]
  --removeAdminAccess <file> <user> <password> [-t target] [-e key]
  --resetFileUUID <file> <user> <password> [-t target] [-e key]
  --uploadDatabases <host> <admin user> <admin password> -sl <files...> [-t folder] [-port N]
  every command: [-f|-force] [-q|-quiet] [-v|-verbose]; a password given as - is read from standard input";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Arity {
    Flag,
    One,
    Many,
}
use Arity::{Flag, Many, One};

/// The options of `cmd`: long name, short name, arity.
fn options(cmd: &str) -> Option<Vec<(&'static str, &'static str, Arity)>> {
    let mut o = vec![
        ("force", "f", Flag),
        ("verbose", "v", Flag),
        ("quiet", "q", Flag),
        ("encryption_key", "e", One),
    ];
    o.extend_from_slice(match cmd {
        "copy" | "clone" | "copyCompress" | "copySelfContained" | "removeEncryption" => {
            &[("target_filename", "t", One)][..]
        }
        "saveAsXML" => &[
            ("target_filename", "t", One),
            ("include_details", "id", Flag),
        ],
        "enableEncryption" => &[
            ("target_filename", "t", One),
            ("sharedID", "s", One),
            ("passcode", "p", One),
            ("passcode_hint", "h", One),
            ("keep_open_storage", "o", Flag),
        ],
        "changeAccountPassword" => &[
            ("target_useraccount", "tu", One),
            ("new_password", "np", One),
        ],
        "recover" => &[
            ("target_filename", "t", One),
            ("generate", "g", One),
            ("rebuildIndex", "i", One),
            ("skipSchema", "r", Flag),
            ("skipStructure", "l", Flag),
            ("keepCaches", "k", Flag),
        ],
        "checkConsistency" => &[],
        "removeAdminAccess" | "resetFileUUID" => &[("target_filename", "t", One)],
        "enableKiosk" => &[],
        "uploadDatabases" => &[
            ("source_filelist", "sl", Many),
            ("target_folder", "t", One),
            ("port", "port", One),
        ],
        "renameFiles" => &[
            ("target_folder", "t", One),
            ("source_filelist", "sl", Many),
            ("regex", "rg", One),
            ("replace_text", "rt", One),
        ],
        "querySize" | "sortBySize" => &[
            ("target_tablename", "tt", One),
            ("target_fieldname", "tf", One),
            ("query_index", "qi", Flag),
            ("quantity", "qu", One),
            ("exclude_container", "ec", Flag),
            ("size_unit", "su", One),
            ("csv_format", "cf", Flag),
        ],
        _ => return None,
    });
    Some(o)
}

/// A parsed command line.
#[derive(Debug, Default)]
pub struct Args {
    pub cmd: String,
    pub pos: Vec<String>,
    pub opts: BTreeMap<&'static str, Vec<String>>,
    /// The values given as `-`, in command-line order: option (None for
    /// a positional argument) and index.
    dashes: Vec<(Option<&'static str>, usize)>,
}

impl Args {
    pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut it = args.into_iter().peekable();
        let cmd = it
            .next()
            .and_then(|c| c.strip_prefix("--").map(str::to_string))
            .ok_or("no command")?;
        let table = options(&cmd).ok_or_else(|| format!("unknown command --{cmd}"))?;
        let is_opt = |a: &str| a.len() > 1 && a.starts_with('-');
        let mut out = Args {
            cmd,
            ..Args::default()
        };
        while let Some(a) = it.next() {
            if !is_opt(&a) {
                if a == "-" {
                    out.dashes.push((None, out.pos.len()));
                }
                out.pos.push(a);
                continue;
            }
            let n = a.trim_start_matches('-');
            let &(long, _, arity) = table
                .iter()
                .find(|(l, s, _)| *l == n || *s == n)
                .ok_or_else(|| format!("unknown option {a} for --{}", out.cmd))?;
            let v = out.opts.entry(long).or_default();
            let dashes = &mut out.dashes;
            let mut add = |x: String| {
                if x == "-" {
                    dashes.push((Some(long), v.len()));
                }
                v.push(x);
            };
            match arity {
                Flag => {}
                One => add(it.next().ok_or_else(|| format!("{a} needs a value"))?),
                Many => {
                    while let Some(x) = it.next_if(|x| !is_opt(x)) {
                        add(x);
                    }
                }
            }
        }
        Ok(out)
    }

    pub fn flag(&self, name: &str) -> bool {
        self.opts.contains_key(name)
    }

    pub fn one(&self, name: &str) -> Option<&str> {
        self.opts
            .get(name)
            .and_then(|v| v.last())
            .map(String::as_str)
    }
}

impl Args {
    /// Replaces each secret given as `-` (the account password,
    /// `-encryption_key`, `-passcode`, `-new_password`) with the next
    /// line of `next`, in command-line order.
    pub fn read_secrets(
        &mut self,
        mut next: impl FnMut() -> Result<String, String>,
    ) -> Result<(), String> {
        let password = match self.cmd.as_str() {
            "renameFiles" => Some(1),
            "recover" | "checkConsistency" => None,
            _ => Some(2),
        };
        for (opt, i) in std::mem::take(&mut self.dashes) {
            let slot = match opt {
                None if Some(i) == password => self.pos.get_mut(i),
                Some(o @ ("encryption_key" | "passcode" | "new_password")) => {
                    self.opts.get_mut(o).and_then(|v| v.get_mut(i))
                }
                _ => None,
            };
            if let Some(slot) = slot {
                *slot = next()?;
            }
        }
        Ok(())
    }
}

/// The next line of standard input.
fn stdin_line() -> Result<String, String> {
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

/// `basecraft-server tool …`.
pub fn cli(args: impl IntoIterator<Item = String>) -> ExitCode {
    let args: Vec<String> = args.into_iter().collect();
    match args.first().map(String::as_str) {
        Some("--help" | "-h") => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Some("--version") => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        _ => {}
    }
    let mut a = match Args::parse(args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match a.read_secrets(stdin_line).and_then(|()| run(&a)) {
        Ok(text) => {
            if !a.flag("quiet") && !text.is_empty() {
                println!("{text}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("--{}: {e}", a.cmd);
            ExitCode::FAILURE
        }
    }
}

/// Runs a parsed command; the text to print.
pub fn run(a: &Args) -> Result<String, String> {
    let key = a.one("encryption_key");
    let force = a.flag("force");
    let file = |i: usize| -> Result<PathBuf, String> {
        a.pos
            .get(i)
            .map(PathBuf::from)
            .ok_or_else(|| format!("missing file\n{USAGE}"))
    };
    let login = |at: usize| -> Result<Login, String> {
        match (a.pos.get(at), a.pos.get(at + 1)) {
            (Some(u), Some(p)) => Ok(Login {
                user: u.clone(),
                password: p.clone(),
            }),
            _ => Err("the account name and password of a full-access account are required".into()),
        }
    };
    let target = |src: &Path, suffix: &str| {
        a.one("target_filename")
            .map_or_else(|| default_target(src, suffix), PathBuf::from)
    };
    match a.cmd.as_str() {
        "copy" | "clone" | "copyCompress" | "copySelfContained" => {
            let (kind, suffix) = match a.cmd.as_str() {
                "copy" => (CopyKind::Copy, "Copy"),
                "clone" => (CopyKind::Clone, "Clone"),
                "copyCompress" => (CopyKind::Compacted, "Compacted"),
                _ => (CopyKind::SelfContained, "Self-contained"),
            };
            let src = file(0)?;
            let dest = target(&src, suffix);
            copy(&src, &login(1)?, key, kind, &dest, force)?;
            Ok(dest.display().to_string())
        }
        "saveAsXML" => {
            let src = file(0)?;
            let dest = a
                .one("target_filename")
                .map_or_else(|| src.with_extension("xml"), PathBuf::from);
            save_as_xml(
                &src,
                &login(1)?,
                key,
                a.flag("include_details"),
                &dest,
                force,
            )?;
            Ok(dest.display().to_string())
        }
        "enableEncryption" => {
            let src = file(0)?;
            let dest = target(&src, "Encrypted");
            let new = NewKey {
                passcode: a.one("passcode").unwrap_or_default().into(),
                shared_id: a.one("sharedID").unwrap_or_default().into(),
                hint: a.one("passcode_hint").unwrap_or_default().into(),
            };
            enable_encryption(&src, &login(1)?, key, &new, &dest, force)?;
            Ok(dest.display().to_string())
        }
        "removeEncryption" => {
            let src = file(0)?;
            let dest = target(&src, "Decrypted");
            remove_encryption(&src, &login(1)?, key, &dest, force)?;
            Ok(dest.display().to_string())
        }
        "changeAccountPassword" => {
            let src = file(0)?;
            let account = a
                .one("target_useraccount")
                .ok_or("-target_useraccount is required")?;
            let np = a.one("new_password").unwrap_or_default();
            change_account_password(&src, &login(1)?, key, account, np)?;
            Ok(format!("password of {account:?} changed"))
        }
        "recover" => {
            use fmstore::recover::{IndexTiming, Mode, Options};
            let src = file(0)?;
            let mode = match a.one("generate").unwrap_or("rebuild") {
                "rebuild" => Mode::Rebuild,
                "datablocks" => Mode::Logical,
                "asis" => Mode::AsIs,
                g => return Err(format!("-generate {g:?}: rebuild, datablocks or asis")),
            };
            let (indexes, index_timing) = match a.one("rebuildIndex").unwrap_or("now") {
                "now" => (true, IndexTiming::Now),
                "later" => (true, IndexTiming::Later),
                "false" => (false, IndexTiming::Now),
                i => return Err(format!("-rebuildIndex {i:?}: now, later or false")),
            };
            let o = Options {
                mode,
                indexes,
                index_timing,
                schema: !a.flag("skipSchema"),
                structure: !a.flag("skipStructure"),
                clear_cache: !a.flag("keepCaches"),
                ..Options::default()
            };
            let dest = target(&src, "Recovered");
            let r = recover(&src, key, &o, &dest, force)?;
            Ok(format!(
                "{}\n{} pages read, {} skipped, {} bytes",
                dest.display(),
                r.pages,
                r.skipped.total(),
                r.size
            ))
        }
        "checkConsistency" => {
            let r = check(&file(0)?, key)?;
            let mut s = format!("{} blocks, {} bad", r.total, r.bad);
            for l in &r.errors {
                s.push_str(&format!("\n{} {}", l.code, l.message));
            }
            if r.ok() { Ok(s) } else { Err(s) }
        }
        "renameFiles" => {
            let files: Vec<PathBuf> = a
                .opts
                .get("source_filelist")
                .into_iter()
                .flatten()
                .flat_map(|p| expand(Path::new(p)))
                .collect();
            if files.is_empty() {
                return Err("-source_filelist names no .fmp12 file".into());
            }
            let to = a.one("target_folder").map_or_else(
                || files[0].parent().unwrap_or(Path::new(".")).to_path_buf(),
                PathBuf::from,
            );
            let done = rename_files(
                &files,
                &login(0)?,
                key,
                a.one("regex").unwrap_or_default(),
                a.one("replace_text").unwrap_or_default(),
                &to,
                force,
            )?;
            Ok(done
                .iter()
                .map(|(o, n)| format!("{o} -> {}", to.join(n).display()))
                .collect::<Vec<_>>()
                .join("\n"))
        }
        "removeAdminAccess" => {
            let src = file(0)?;
            let dest = target(&src, "No Admin");
            let gone = remove_admin_access(&src, &login(1)?, key, &dest, force)?;
            Ok(format!("{}
removed: {}", dest.display(), gone.join(", ")))
        }
        "resetFileUUID" => {
            let src = file(0)?;
            let dest = target(&src, "New UUID");
            let u = reset_file_uuid(&src, &login(1)?, key, &dest, force)?;
            Ok(format!("{}
UUID {u}", dest.display()))
        }
        // Where FileMaker keeps the kiosk switch was not observed.
        "enableKiosk" => Err("not supported: where a file keeps its kiosk setting is not known (docs/admin/tools.md)".into()),
        "uploadDatabases" => upload(a),
        "querySize" | "sortBySize" => {
            let src = file(0)?;
            let f = open(&src, key)?;
            full_access(&f, &login(1)?)?;
            size_report(a, &sizes(&f)?)
        }
        c => Err(format!("unknown command --{c}")),
    }
}

/// `--uploadDatabases`: sends `.fmp12` files to the basecraft-server
/// running on this machine through its Admin API (`POST
/// /databases/upload`), logged in as its administrator, in clear on the
/// loopback address as `fmsadmin` does. Another host would need TLS with
/// certificate checks the project has no root certificates for.
fn upload(a: &Args) -> Result<String, String> {
    let (Some(host), Some(user), Some(password)) = (a.pos.first(), a.pos.get(1), a.pos.get(2))
    else {
        return Err("the host, the administrator's name and password are required".into());
    };
    if !matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1") {
        return Err(format!(
            "{host}: only this machine's server (localhost) is supported"
        ));
    }
    let port = match a.one("port") {
        Some(p) => p.parse().map_err(|_| format!("-port {p:?}"))?,
        None => 443,
    };
    let files: Vec<PathBuf> = a
        .opts
        .get("source_filelist")
        .into_iter()
        .flatten()
        .flat_map(|p| expand(Path::new(p)))
        .collect();
    if files.is_empty() {
        return Err("-source_filelist names no .fmp12 file".into());
    }
    let api = crate::fmsadmin::Api::login(port, user, password)?;
    let r = files
        .iter()
        .map(|f| {
            let data = std::fs::read(f).map_err(|e| format!("{}: {e}", f.display()))?;
            let name = f.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            let boundary = format!("bcsrv{:016x}", crate::random_u64());
            let dest = a.one("target_folder").unwrap_or("");
            let mut body = Vec::new();
            body.extend(
                format!(
                    "--{boundary}\r\nContent-Disposition: form-data; name=\"uploadFile\"; filename=\"{}\"\r\nContent-Type: application/octet-stream\r\n\r\n",
                    name.replace('"', "")
                )
                .bytes(),
            );
            body.extend(&data);
            body.extend(
                format!(
                    "\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"uploadDest\"\r\n\r\n{dest}\r\n--{boundary}--\r\n"
                )
                .bytes(),
            );
            let ctype = format!("multipart/form-data; boundary={boundary}");
            api.send("POST", "/databases/upload", &ctype, &body)
                .map_err(|e| format!("{name}: {e}"))?;
            Ok(format!("{name} uploaded"))
        })
        .collect::<Result<Vec<String>, String>>();
    api.logout();
    r.map(|l| l.join("\n"))
}

/// A path of `-source_filelist`: a file, or the `.fmp12` files of a folder.
fn expand(p: &Path) -> Vec<PathBuf> {
    if !p.is_dir() {
        return vec![p.to_path_buf()];
    }
    let mut v: Vec<PathBuf> = std::fs::read_dir(p)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("fmp12"))
        })
        .collect();
    v.sort();
    v
}

fn size_report(a: &Args, all: &[TableSize]) -> Result<String, String> {
    let unit = a.one("size_unit").unwrap_or("bytes");
    let ec = a.flag("exclude_container");
    let qi = a.flag("query_index");
    let table = |name: &str| {
        all.iter()
            .find(|t| t.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| format!("no table {name:?}"))
    };
    let pick = |f: &FieldSize| if qi { f.index } else { f.data };
    if a.cmd == "querySize" {
        let n = match (a.one("target_tablename"), a.one("target_fieldname")) {
            (None, None) => all.iter().map(|t| t.data(ec)).sum(),
            (Some(t), None) => table(t)?.data(ec),
            (Some(t), Some(f)) => table(t)?
                .fields
                .iter()
                .find(|x| x.name.eq_ignore_ascii_case(f))
                .map(pick)
                .ok_or_else(|| format!("no field {f:?} in {t:?}"))?,
            (None, Some(_)) => return Err("-target_fieldname needs -target_tablename".into()),
        };
        return show_size(n, unit);
    }
    let t = table(
        a.one("target_tablename")
            .ok_or("-target_tablename is required")?,
    )?;
    let mut rows: Vec<&FieldSize> = t.fields.iter().filter(|f| !(ec && f.container)).collect();
    rows.sort_by(|x, y| pick(y).cmp(&pick(x)).then(x.name.cmp(&y.name)));
    if let Some(q) = a.one("quantity") {
        rows.truncate(q.parse().map_err(|_| format!("-quantity {q:?}"))?);
    }
    let csv = a.flag("csv_format");
    let mut lines = Vec::new();
    if csv {
        lines.push(format!("Field,Size ({unit})"));
    }
    for f in rows {
        let s = show_size(pick(f), unit)?;
        lines.push(if csv {
            format!("\"{}\",{s}", f.name.replace('"', "\"\""))
        } else {
            format!("{}\t{s}", f.name)
        });
    }
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Result<Args, String> {
        Args::parse(s.split(' ').map(String::from))
    }

    #[test]
    fn command_lines() {
        let a = parse("--copy a.fmp12 Admin pw -t b.fmp12 -f").unwrap_or_default();
        assert_eq!(a.cmd, "copy");
        assert_eq!(a.pos, ["a.fmp12", "Admin", "pw"]);
        assert_eq!(a.one("target_filename"), Some("b.fmp12"));
        assert!(a.flag("force"));
        // -p is the passcode for encryption …
        let a = parse("--enableEncryption a A p -p k -s id").unwrap_or_default();
        assert_eq!(a.one("passcode"), Some("k"));
        assert_eq!(a.one("sharedID"), Some("id"));
        let a = parse("--renameFiles A p -sl x.fmp12 y.fmp12 -rg x -rt z").unwrap_or_default();
        assert_eq!(a.opts["source_filelist"], ["x.fmp12", "y.fmp12"]);
        assert_eq!(a.one("replace_text"), Some("z"));
        assert!(parse("--copy a -p x").is_err());
        assert!(parse("--enableKiosk a -t b").is_err());
        assert!(parse("--frobnicate a").is_err());
        assert!(parse("--copy a -t").is_err());
    }

    #[test]
    fn secrets_in_order() {
        let mut lines = ["one", "two", "three"].into_iter().map(String::from);
        let mut a = parse("--changeAccountPassword f A - -np - -tu - -e -").unwrap_or_default();
        assert!(
            a.read_secrets(|| lines.next().ok_or_else(|| "eof".to_string()))
                .is_ok()
        );
        assert_eq!(a.pos[2], "one");
        assert_eq!(a.one("new_password"), Some("two"));
        // -target_useraccount is not a secret.
        assert_eq!(a.one("target_useraccount"), Some("-"));
        assert_eq!(a.one("encryption_key"), Some("three"));
    }

    #[test]
    fn units() {
        assert_eq!(show_size(1536, "bytes").as_deref(), Ok("1536"));
        assert_eq!(show_size(1536, "kb").as_deref(), Ok("1.50"));
        assert_eq!(show_size(3 << 20, "mb").as_deref(), Ok("3.00"));
        assert!(show_size(1, "tb").is_err());
    }
}
