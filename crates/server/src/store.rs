//! A hosted `.fmp12` file as the key/value tree that travels on the wire
//! (docs/protocol/architecture.md §3), read and written with BaseCraft's
//! `fmp12` crate.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use fmp12::Chunk;
use fmp12::save::{key_int, path_elem};
use fmp12::security::Security;
use fmp12::write::{self, Entry, Item};

use crate::find;
use crate::rights::{Mentions, Seen, View};
use crate::stack::Key;

/// What a download finds under a key.
#[derive(Debug, PartialEq, Eq)]
pub enum Found {
    /// The entries under the key, as a stream relative to it, and the
    /// offset where each entry starts.
    Node(Vec<u8>, Vec<usize>),
    /// The key names one value of its parent node.
    Value(Vec<u8>),
    Missing,
}

/// What `UPLOAD_TO_HOST` does at its key (schema.md §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Upload {
    /// The sub-tree at the key becomes these entries (absolute paths).
    Replace(Vec<Entry>),
    /// The key names a value of its parent node, set to these octets.
    Put(Vec<u8>),
    /// The sub-tree or the value at the key goes.
    Delete,
}

/// Field flags of a table's pending changes `[T].[3].[1].[253]`, which
/// `UPDATE_TABLE` carries out (schema.md §4).
pub mod pending {
    /// The field was deleted: its values go (to verify: the bit's meaning).
    pub const DELETED: u32 = 0x01;
    /// The field has an index node to create (to verify).
    pub const INDEXED: u32 = 0x10;
    /// The field's values are to be recomputed or converted (to verify).
    pub const RECOMPUTE: u32 = 0x40;
}

/// A record change listed by `COMMIT_RECORDS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub table: Vec<u8>,
    pub record: u32,
    pub delete: bool,
}

pub struct Store {
    pub path: PathBuf,
    /// Shared with server scripts and Data API calls, which read it
    /// without holding the store.
    pub(crate) file: std::sync::Arc<fmp12::File>,
    pub entries: Vec<Entry>,
    pub security: Security,
    /// The keys of the base tables, as `[3].[16].[5]` spells them.
    pub table_keys: BTreeSet<Vec<u8>>,
    /// The scripts set to run with full access privileges.
    pub elevated: Vec<u32>,
    /// `[2]` key 254, which the LOGIN key mixes in (authentication.md §3.2).
    pub file_value: u32,
    /// False when a rewrite could lose data (leaves the index does not reach).
    pub writable: bool,
    /// Ids handed out, per node holding the last id used in key 0: record
    /// ids (`CREATE_RECORD`, by table `[T]`) and catalogue ids (the `QUERY`
    /// allocation step, by catalogue `[C].[1]`).
    allocated: BTreeMap<Key, u32>,
    /// Locks held, by key: owner (a connection) and lock type.
    pub locks: BTreeMap<Key, (u64, u16)>,
    /// (table, field) whose index a server script's find announced
    /// (`scripts::INDEXED`).
    pub(crate) indexed: BTreeSet<(u32, u32)>,
    /// Field indexes read or computed for finds, by (table, field); cleared
    /// when the file changes.
    indexes: BTreeMap<(Vec<u8>, u32), find::Index>,
    /// The fields its structure reads, once asked for; cleared when the
    /// file changes.
    mentions: Option<std::sync::Arc<Mentions>>,
    /// What changed on disk since the shared database last caught up
    /// (`scripts::transact`).
    pub(crate) behind: Behind,
}

/// Writes the shared database has not seen: records and serial-number
/// fields it re-reads alone, or anything else (`all`: loaded again).
#[derive(Debug, Default)]
pub(crate) struct Behind {
    pub all: bool,
    /// (table, record).
    pub records: BTreeSet<(u32, u32)>,
    /// (table, field) whose next serial value moved.
    pub serials: BTreeSet<(u32, u32)>,
}

/// A field's type, index language and stored texts by record id.
pub type Values = (
    fmp12::schema::DataType,
    fmstore::index::Lang,
    BTreeMap<u32, String>,
);

/// A parse error, a refused write, or an I/O error, as text for the log.
pub type Result<T> = std::result::Result<T, String>;

/// The lock classes of the multi-granularity model (architecture.md §5),
/// strongest last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    /// No lock, notify and intent-notify: no access right.
    None,
    IntentRead,
    IntentWrite,
    Read,
    ReadIntentWrite,
    Write,
}

/// A lock type as sent in `LOCK` (commands.md `0x3C`): 9 write and 10
/// exclusive are captured; the others follow the order of the modes in
/// architecture.md §5 (0 none, 1–4 intent notify/read/write/exclusive,
/// 5 notify, 6 read, 7–8 read with intent write/exclusive, 11–12 the
/// reject variants).
fn class(ty: u16) -> Class {
    match ty {
        2 => Class::IntentRead,
        3 | 4 => Class::IntentWrite,
        6 => Class::Read,
        7 | 8 => Class::ReadIntentWrite,
        9..=12 => Class::Write,
        _ => Class::None,
    }
}

/// What a lock implies on the ancestors of its key.
fn intent(c: Class) -> Class {
    match c {
        Class::None => Class::None,
        Class::IntentRead | Class::Read => Class::IntentRead,
        _ => Class::IntentWrite,
    }
}

/// The textbook compatibility matrix (IS, IX, S, SIX, X).
fn compatible(a: Class, b: Class) -> bool {
    use Class::*;
    let (a, b) = (a.min(b), a.max(b));
    match (a, b) {
        (None, _) => true,
        (IntentRead, x) => x != Write,
        (IntentWrite, x) => x == IntentWrite,
        (Read, x) => x == Read,
        _ => false,
    }
}

impl Store {
    /// The owner of a lock that keeps `owner` from locking `key` with
    /// type `ty`: a lock of another owner on the key itself, on one of its
    /// ancestors (which holds the whole sub-tree), or below it (whose
    /// intent lock sits on the key). A lock on an ancestor only blocks
    /// through the intent the request puts there, so record locks under
    /// one table do not block each other.
    pub fn lock_holder(&self, key: &[Vec<u8>], ty: u16, owner: u64) -> Option<u64> {
        let want = class(ty);
        self.locks
            .iter()
            .filter(|(_, (o, _))| *o != owner)
            .find(|(k, (_, t))| {
                let held = class(*t);
                if k.as_slice() == key {
                    !compatible(want, held)
                } else if key.starts_with(k) {
                    !compatible(intent(want), held)
                } else if k.starts_with(key) {
                    !compatible(want, intent(held))
                } else {
                    false
                }
            })
            .map(|(_, (o, _))| *o)
    }

    pub fn open(path: &Path) -> Result<Store> {
        Self::open_with(path, None)
    }

    /// Opens a file, encrypted (SEC-04) when `password` is given: the
    /// file is decrypted in memory and every save encrypts it again.
    pub fn open_with(path: &Path, password: Option<&str>) -> Result<Store> {
        let t = std::time::Instant::now();
        let file = match password {
            Some(p) => fmp12::File::open_encrypted(path, p),
            None => fmp12::File::open(path),
        }
        .map_err(|e| e.to_string())?;
        crate::logs::disk(t.elapsed(), file.bytes().len() as u64, false);
        let mut s = Store {
            path: path.to_path_buf(),
            file: std::sync::Arc::new(file),
            entries: Vec::new(),
            security: Security::default(),
            table_keys: BTreeSet::new(),
            elevated: Vec::new(),
            file_value: 0,
            writable: false,
            allocated: BTreeMap::new(),
            locks: BTreeMap::new(),
            indexed: BTreeSet::new(),
            indexes: BTreeMap::new(),
            mentions: None,
            behind: Behind::default(),
        };
        s.reload()?;
        Ok(s)
    }

    /// Stands for an encrypted file not yet opened with its password
    /// (SEC-04): an empty file with no accounts, never written.
    pub fn locked(path: &Path) -> Result<Store> {
        let blank = fmp12::schema_edit::new_file("Locked")
            .map_err(|e| format!("{e:?}"))
            .and_then(|b| fmp12::File::from_bytes(b).map_err(|e| e.to_string()))?;
        Ok(Store {
            path: path.to_path_buf(),
            file: std::sync::Arc::new(blank),
            entries: Vec::new(),
            security: Security::default(),
            table_keys: BTreeSet::new(),
            elevated: Vec::new(),
            file_value: 0,
            writable: false,
            allocated: BTreeMap::new(),
            locks: BTreeMap::new(),
            indexed: BTreeSet::new(),
            indexes: BTreeMap::new(),
            mentions: None,
            behind: Behind::default(),
        })
    }

    /// Decrypted from an encrypted file (SEC-04).
    pub fn is_encrypted(&self) -> bool {
        self.file.is_encrypted()
    }

    /// Reads the entries again from the file last saved, after a panic that
    /// may have left them half changed.
    pub(crate) fn recover(&mut self) -> Result<()> {
        self.behind.all = true;
        // A locked encrypted file's stand-in has none.
        if self.writable { self.reload() } else { Ok(()) }
    }

    fn reload(&mut self) -> Result<()> {
        self.entries = write::entries(&self.file).map_err(|e| e.to_string())?;
        self.writable = self.file.unreached_leaves() == 0;
        self.indexes.clear();
        self.mentions = None;
        self.security = Security::load(&self.file).map_err(|e| e.to_string())?;
        self.table_keys.clear();
        self.elevated.clear();
        for e in &self.entries {
            let path: Vec<&[u8]> = e.path.iter().map(Vec::as_slice).collect();
            match path[..] {
                [[3], [16], [5], t] => {
                    self.table_keys.insert(t.to_vec());
                }
                // Key F1: the script's flags.
                [[17], [5], id] => {
                    if let Ok([Chunk::Kv { key: 0xF1, data }]) =
                        fmp12::chunk::parse(&e.item).as_deref()
                        && let Ok(f) = <[u8; 8]>::try_from(*data)
                        && u64::from_be_bytes(f) & fmstore::scripts::F1_FULL_ACCESS != 0
                    {
                        self.elevated.extend(key_int(id));
                    }
                }
                _ => {}
            }
        }
        self.file_value = self
            .value(&[vec![2]], 254)
            .and_then(|v| v.try_into().ok())
            .map_or(0, u32::from_be_bytes);
        Ok(())
    }

    /// The file's formats as one of BaseCraft's locales.
    pub fn locale(&self) -> &'static fmlocale::LocaleElements {
        crate::calc::locale(&self.file)
    }

    pub fn file_size(&self) -> u64 {
        self.file.bytes().len() as u64
    }

    /// Value `key` of the node at `path`.
    pub fn value(&self, path: &[Vec<u8>], key: u32) -> Option<Vec<u8>> {
        self.entries
            .iter()
            .filter(|e| e.path == path)
            .find_map(|e| match fmp12::chunk::parse(&e.item).ok()?.first() {
                Some(Chunk::Kv { key: k, data }) if *k == key => Some(data.to_vec()),
                _ => None,
            })
    }

    // ponytail: a linear scan of the entries per request; index them by
    // path when hosted files grow large.
    pub fn download(&self, key: &Key) -> Found {
        self.download_as(key, &View::default())
    }

    /// [`Store::download`] without what `view` hides.
    pub fn download_as(&self, key: &Key, view: &View) -> Found {
        let under: Vec<&Entry> = self
            .entries
            .iter()
            .filter(|e| e.path.starts_with(key) && view.shows_entry(e))
            .collect();
        if !under.is_empty() {
            let (b, marks) = stream_marks(under.into_iter(), key.len());
            return Found::Node(b, marks);
        }
        let Some((last, parent)) = key.split_last() else {
            return Found::Missing;
        };
        if !view.shows(key) {
            return Found::Missing;
        }
        // A long key (a container's `FILE` stream) names its value by
        // its octets (containers.md §4).
        let long = || {
            self.entries.iter().filter(|e| e.path == parent).find_map(
                |e| match fmp12::chunk::parse(&e.item).ok()?.first()? {
                    Chunk::KvLong { key, data } if *key == last.as_slice() => Some(data.to_vec()),
                    _ => None,
                },
            )
        };
        let value = match last.len() {
            1..=3 => fmp12::path_int(last).and_then(|k| self.value(parent, k)),
            _ => long(),
        };
        value.map_or(Found::Missing, Found::Value)
    }

    /// The records `ids` of the node `base` (e.g. `[129].[5]`) in one stream.
    pub fn download_list(&self, base: &Key, ids: &BTreeSet<u32>, view: &View) -> Vec<u8> {
        let es = self.entries.iter().filter(|e| {
            e.path.starts_with(base)
                && match e.path.get(base.len()) {
                    None => e.item == [0x80],
                    Some(c) => key_int(c).is_some_and(|r| ids.contains(&r)),
                }
                && view.shows_entry(e)
        });
        stream(es, base.len())
    }

    /// Record ids of `[T].[13]`.
    pub fn all_records(&self, table: &[u8]) -> BTreeSet<u32> {
        let p13 = [table.to_vec(), vec![13]];
        id_sets(self.entries.iter().filter(|e| e.path == p13))
    }

    /// Runs a find program (QUERY); the reply stream (find.rs).
    pub fn query(&mut self, program: &[Entry]) -> Option<Vec<u8>> {
        self.query_as(program, &View::default())
    }

    /// [`Store::query`] on what `view` leaves.
    pub fn query_as(&mut self, program: &[Entry], view: &View) -> Option<Vec<u8>> {
        find::run(&mut Seen { st: self, view }, program)
    }

    /// The fields the file's structure reads.
    pub(crate) fn mentions(&mut self) -> std::sync::Arc<Mentions> {
        let m = match self.mentions.take() {
            Some(m) => m,
            None => std::sync::Arc::new(Mentions::read(self)),
        };
        self.mentions = Some(m.clone());
        m
    }

    /// The index of `field` of `table` (`[T].[1].[F].[sub].[key]`): the
    /// file's, or computed from the records when the file has none (a
    /// field never indexed yet, an unstored calculation).
    pub fn index(&mut self, table: &[u8], field: u32) -> &find::Index {
        let k = (table.to_vec(), field);
        if !self.indexes.contains_key(&k) {
            let node = [table.to_vec(), vec![1], fmp12::save::path_elem(field)];
            let mut idx = find::Index::new();
            for e in self.entries.iter().filter(|e| e.path.len() == 5) {
                if e.path[..3] == node && e.path[3].len() == 1 {
                    let ids = id_sets(std::iter::once(e));
                    idx.entry((e.path[3][0], e.path[4].clone()))
                        .or_default()
                        .extend(ids);
                }
            }
            // A sub-index the file lacks (never indexed, words only, an
            // unstored calculation) is computed from the records.
            let have: BTreeSet<u8> = idx.keys().map(|(s, _)| *s).collect();
            if have.len() < 2 {
                for (k, ids) in self.computed_index(table, field) {
                    if !have.contains(&k.0) {
                        idx.insert(k, ids);
                    }
                }
            }
            self.indexes.insert(k.clone(), idx);
        }
        &self.indexes[&k]
    }

    /// Each record's value of `field` of `table` (repetition 1), with the
    /// field's type and index language: the stored value, or the formula's
    /// result for an unstored calculation.
    pub fn values(&self, table: &[u8], field: u32) -> Option<Values> {
        let t = fmp12::path_int(table)?;
        let tables = fmp12::schema::tables(&self.file).ok()?;
        let tbl = tables.iter().find(|x| x.id == t)?;
        let def = tbl.fields.get(&field)?;
        let lang = u16::try_from(def.language())
            .ok()
            .and_then(fmstore::index::Lang::from_w3)
            .unwrap_or(fmstore::index::Lang::English);
        let out = if def.kind() == fmp12::schema::FieldKind::Calculated && !def.stored() {
            crate::calc::values(&self.file, t, field)?
        } else {
            fmp12::schema::records(&self.file, tbl)
                .ok()?
                .into_iter()
                .map(|(id, mut rec)| (id, rec.remove(&field).unwrap_or_default()))
                .collect()
        };
        Some((def.data_type(), lang, out))
    }

    /// The definition of `field` of base table `table`.
    pub fn field(&self, table: u32, field: u32) -> Option<fmp12::schema::Field> {
        fmp12::schema::tables(&self.file)
            .ok()?
            .into_iter()
            .find(|t| t.id == table)?
            .fields
            .remove(&field)
    }

    /// The file's number and date formats, for reading stored values.
    pub fn number_locale(&self) -> cal02::Locale {
        let loc = fmp12::schema::locale(&self.file);
        cal02::Locale {
            decimal: loc.as_ref().map_or('.', |l| l.decimal),
            // ponytail: year-first files read as day-first.
            month_first: loc.is_ok_and(|l| l.date_order == fmp12::schema::DateOrder::Mdy),
        }
    }

    /// Each record's value of the stored calculation `field` of base table
    /// `table`; `None` for any other field.
    fn stored_calc(&self, table: u32, field: u32) -> Option<BTreeMap<u32, String>> {
        let tables = fmp12::schema::tables(&self.file).ok()?;
        let def = tables.iter().find(|x| x.id == table)?.fields.get(&field)?;
        if !def.stored() {
            return None;
        }
        crate::calc::values(&self.file, table, field)
    }

    /// Index keys of every record, as FileMaker builds them: words and
    /// whole values for text, typed keys read in the file's formats for
    /// numbers, dates and times.
    fn computed_index(&self, table: &[u8], field: u32) -> find::Index {
        let mut idx = find::Index::new();
        let Some((ty, lang, values)) = self.values(table, field) else {
            return idx;
        };
        let loc = self.number_locale();
        for (id, text) in values {
            for k in index_keys(&text, ty, lang, &loc) {
                idx.entry(k).or_default().insert(id);
            }
        }
        idx
    }

    /// A new record id for `table` (`[T]` key 0 is the last one used).
    pub fn new_record_id(&mut self, table: &[u8]) -> u32 {
        let node = vec![table.to_vec()];
        let stored = self
            .value(&node, 0)
            .and_then(|v| fmp12::save::read_counter(&v))
            .unwrap_or(0);
        let a = self.allocated.entry(node).or_insert(0);
        *a = (*a).max(stored) + 1;
        *a
    }

    /// A new id after the last one used, key 0 of `node`; never handed
    /// out twice while the file is hosted.
    pub fn next_id(&mut self, node: &[Vec<u8>]) -> u32 {
        let stored = self.len_int(node, 0) as u32;
        let a = self.allocated.entry(node.to_vec()).or_insert(0);
        *a = (*a).max(stored) + 1;
        *a
    }

    /// Value `key` of `path` read as a length-prefixed integer (0 when
    /// missing).
    pub fn len_int(&self, path: &[Vec<u8>], key: u32) -> u64 {
        self.value(path, key)
            .and_then(|v| fmp12::save::read_len_int(&v))
            .unwrap_or(0)
    }

    /// The modification count of the node `path`, `None` when it does not
    /// exist.
    pub fn mod_count(&self, path: &[Vec<u8>]) -> Option<u64> {
        let found = self.entries.iter().any(|e| e.path.starts_with(path));
        found.then(|| self.len_int(path, 252))
    }

    /// The next value of the serial-number field `field` of `table`, which
    /// is moved on and saved.
    pub fn next_serial(&mut self, table: &[u8], field: u32) -> Result<String> {
        let t = fmp12::path_int(table).ok_or("bad table key")?;
        let tables = fmp12::schema::tables(&self.file).map_err(|e| e.to_string())?;
        let serials: Vec<(u32, &fmp12::schema::Field)> = tables
            .iter()
            .find(|x| x.id == t)
            .map(|x| {
                x.fields
                    .iter()
                    .filter(|(_, f)| f.auto_serial())
                    .map(|(i, f)| (*i, f))
                    .collect()
            })
            .unwrap_or_default();
        // The request names the field (commands.md §5, to verify); a table
        // with one serial field needs no guess.
        let (field, f) = match serials.iter().find(|(i, _)| *i == field) {
            Some(x) => *x,
            None if serials.len() == 1 => serials[0],
            None => return Err("no such serial field".into()),
        };
        let value = f.serial_next.clone();
        let next = increment(&value, f.serial_increment());
        self.set_serial(t, field, &next)?;
        Ok(value)
    }

    /// Sets the next value of serial-number field `field` of table `t`.
    pub(crate) fn set_serial(&mut self, t: u32, field: u32, next: &str) -> Result<()> {
        let path = vec![
            path_elem(t),
            vec![3],
            vec![5],
            fmp12::save::path_elem(field),
        ];
        // One item changes: written in place, else by a full rewrite.
        let item = kv(&path, 12, fmp12::save::encode_text(next));
        if let Some((k, v)) = entry_item(&item) {
            let mut bytes = self.file.bytes().to_vec();
            let layout = fmstore::update::Layout::default();
            match fmstore::update::put(&mut bytes, k, v, layout) {
                Ok(_) => {
                    self.write(bytes)?;
                    self.behind.serials.insert((t, field));
                    return Ok(());
                }
                Err(e) => eprintln!("  serial in place not possible ({e}): full rewrite"),
            }
        }
        let mut entries = self.entries.clone();
        let item = item.item;
        let is12 = |e: &Entry| {
            e.path == path
                && matches!(
                    fmp12::chunk::parse(&e.item).ok().as_deref(),
                    Some([Chunk::Kv { key: 12, .. }])
                )
        };
        entries.retain(|e| !is12(e));
        entries.push(Entry { path, item });
        self.rewrite(entries, &[])
    }

    /// Applies an `UPLOAD_TO_HOST` at `key` and saves.
    pub fn upload(&mut self, key: &Key, op: Upload) -> Result<()> {
        if key.is_empty() {
            return Err("an empty key names the whole file".into());
        }
        let mut entries = self.entries.clone();
        let value_key = key
            .split_last()
            .and_then(|(last, parent)| Some((parent, fmp12::path_int(last)?)));
        match op {
            Upload::Replace(content) => {
                entries.retain(|e| !e.path.starts_with(key));
                entries.extend(content);
            }
            Upload::Put(data) => {
                let (parent, k) = value_key.ok_or("no value key")?;
                set_kv(&mut entries, parent, k, data);
            }
            Upload::Delete => {
                entries.retain(|e| !e.path.starts_with(key));
                if let Some((parent, k)) = value_key {
                    remove_kv(&mut entries, parent, k);
                }
            }
        }
        self.rewrite(entries, &[])
    }

    /// Copies `content` (absolute paths) in: each child node of `dest` it
    /// holds replaces the child of that name (the `QUERY` insert step).
    pub fn insert(&mut self, dest: &Key, content: Vec<Entry>) -> Result<()> {
        if dest.is_empty() {
            return Err("an empty key names the whole file".into());
        }
        let children: BTreeSet<Key> = content
            .iter()
            .filter_map(|e| e.path.get(..=dest.len()).map(<[_]>::to_vec))
            .collect();
        let mut entries = self.entries.clone();
        entries.retain(|e| !children.iter().any(|c| e.path.starts_with(c)));
        if !entries.iter().any(|e| e.path == *dest && e.item == [0x80]) {
            entries.push(mark(dest));
        }
        entries.extend(content);
        self.rewrite(entries, &[])
    }

    /// `COMPARE_MOD_COUNTS`: the client's cached modification counts
    /// (key 252) that differ from the file's, as a stream rooted like the
    /// request (schema.md §3). In `cached`, value 1 of a node `[P]` is the
    /// count of `[P].[1]`, value `i` of `[P].[5]` the count of `[P].[5].[i]`
    /// (a long key for long ids). A bare id (a data item) has no count: an
    /// item is then not compared, a node `[P]` the file lacks reads as 0.
    ///
    /// FileMaker Pro keeps one cache for all accounts, and a record without
    /// the fields hidden from one has the record's own count. In a file with
    /// an active account that is not [Full Access], every cached record is
    /// listed: another account, or the same with new rights, reads it again.
    pub fn stale(&self, cached: &[Entry]) -> Vec<u8> {
        // One pass over the file for all the listed items: their counts, and
        // the nodes that exist.
        let mut counts: HashMap<&[Vec<u8>], u64> = HashMap::new();
        let mut nodes: HashSet<&[Vec<u8>]> = HashSet::new();
        for e in &self.entries {
            for n in (0..=e.path.len()).rev() {
                if !nodes.insert(&e.path[..n]) {
                    break;
                }
            }
            if let [1..=7, 252, ..] = e.item[..]
                && let Some(Chunk::Kv { key: 252, data }) = fmp12::chunk::parse(&e.item)
                    .ok()
                    .and_then(|c| c.first().copied())
            {
                let n = fmp12::save::read_len_int(data).unwrap_or(0);
                counts.entry(&e.path).or_insert(n);
            }
        }
        let accounts = &self.security.accounts;
        let limited = accounts.iter().any(|a| a.active && a.privilege_set != 1);
        let mut out = vec![mark(&[])];
        let mut marked: HashSet<Key> = HashSet::new();
        for e in cached {
            // Read as key and value: a 3-octet record key (past 16 511) with a
            // short value is no `Chunk::Kv`.
            let Some((key, count)) = key_value(&e.item) else {
                continue;
            };
            let record = e.path.len() == 2 && fmp12::path_int(&e.path[0]).is_some_and(|t| t >= 128);
            let item = e.path.last().is_some_and(|l| *l == [5]);
            // FileMaker Pro also uses cached records it lists by id alone.
            let again = limited && record && item;
            let count = (!count.is_empty()).then(|| fmp12::save::read_len_int(&count));
            if if item {
                count.is_none() && !again
            } else {
                key != [1]
            } {
                continue;
            }
            let count = count.flatten();
            let elem = match key.len() {
                1 | 2 => fmp12::path_int(&key).map_or(key.clone(), path_elem),
                _ => key.clone(),
            };
            let full = [&e.path[..], &[elem]].concat();
            let server = counts.get(&full[..]).copied().unwrap_or(0);
            let changed = match count {
                Some(n) => again || n != server,
                None => again || !item && !nodes.contains(&e.path[..]),
            };
            if !changed {
                continue;
            }
            for n in 1..=e.path.len() {
                if marked.insert(e.path[..n].to_vec()) {
                    out.push(mark(&e.path[..n]));
                }
            }
            // A changed record of a table's record node `[T].[5]` that the
            // host has comes back as 1, not as the host's count, as
            // FileMaker Server answers (client-cache.md §3.2).
            let data = fmp12::save::len_int(if record && item && nodes.contains(&full[..]) {
                1
            } else {
                server
            });
            out.push(Entry {
                path: e.path.clone(),
                item: fmp12::save::kv_raw(&key, &data),
            });
        }
        write::sort(&mut out);
        stream(out.iter(), 0)
    }

    /// `UPDATE_TABLE`: carries out the pending field changes the client
    /// uploaded with the table's field catalogue (`[T].[3].[1].[253]`),
    /// removes that node, and drops the record-list caches `[TO].[7]` of
    /// the table's occurrences, as FileMaker Server does (schema.md §4).
    /// True when record values were computed (a stored calculation).
    pub fn update_table(&mut self, table: &[u8]) -> Result<bool> {
        let t = table.to_vec();
        let id = fmp12::path_int(table).ok_or("bad table key")?;
        let node = vec![t.clone(), vec![3], vec![1], vec![253]];
        let ops: Vec<(u32, u32)> = self
            .entries
            .iter()
            .filter(|e| e.path == node)
            .filter_map(|e| match fmp12::chunk::parse(&e.item).ok()?.first() {
                Some(Chunk::Kv { key, data }) => {
                    Some((*key, u32::from_be_bytes((*data).try_into().ok()?)))
                }
                _ => None,
            })
            .collect();
        let mut entries = self.entries.clone();
        let mut computed = false;
        entries.retain(|e| !e.path.starts_with(&node));
        let records: Vec<Key> = entries
            .iter()
            .filter(|e| e.path.len() == 3 && e.path[0] == t && e.path[1] == [5] && e.item == [0x80])
            .map(|e| e.path.clone())
            .collect();
        for (f, flags) in ops {
            let fe = fmp12::save::path_elem(f);
            let index = vec![t.clone(), vec![1], fe.clone()];
            let defined = entries.iter().any(|e| {
                e.path
                    .starts_with(&[t.clone(), vec![3], vec![5], fe.clone()])
            });
            eprintln!("  update table: field {f} flags {flags:#x}");
            if flags & (pending::DELETED | pending::RECOMPUTE) != 0 {
                entries.retain(|e| !e.path.starts_with(&index));
            }
            // A field still defined keeps its values whatever the flags say.
            if flags & pending::DELETED != 0 && !defined {
                for r in &records {
                    remove_values(&mut entries, r, f);
                    bump(&mut entries, r);
                }
            }
            // A stored calculation, added or changed: its value in every
            // record, computed from the formula the client uploaded.
            if flags & pending::RECOMPUTE != 0
                && defined
                && let Some(values) = self.stored_calc(id, f)
            {
                for r in &records {
                    let Some(v) = key_int(&r[2]).and_then(|i| values.get(&i)) else {
                        continue;
                    };
                    remove_values(&mut entries, r, f);
                    if !v.is_empty() {
                        entries.extend(fmp12::save::value_entries(r, f, v));
                    }
                    bump(&mut entries, r);
                }
                computed = true;
            }
            if flags & pending::INDEXED != 0 && !entries.iter().any(|e| e.path == index) {
                let stats = write::encode(&Item::Kv {
                    key: 16,
                    data: vec![0; 16],
                });
                entries.extend([
                    mark(&index),
                    Entry {
                        path: index,
                        item: stats,
                    },
                ]);
            }
        }
        for p in [vec![t.clone()], vec![t.clone(), vec![1]]] {
            if !entries.iter().any(|e| e.path == p && e.item == [0x80]) {
                entries.push(mark(&p));
            }
        }
        for to in fmp12::graph::table_occurrences(&self.file).map_err(|e| e.to_string())? {
            if to.base_table == id && to.id >= 128 {
                let [_, _, hi, lo] = (to.id - 128).to_be_bytes();
                let cache = vec![vec![0xD0, hi, lo], vec![7]];
                entries.retain(|e| !e.path.starts_with(&cache));
            }
        }
        self.rewrite(entries, &[])?;
        Ok(computed)
    }

    /// Applies a commit: each changed record's sub-tree is replaced by its
    /// uploaded entries (absolute paths) or removed, then the record-id
    /// set, the last record id and the table's change counter follow, and
    /// the table's indexes. Written in place (only the leaves that change,
    /// the edited records' index keys), else by a full rewrite.
    pub fn commit(&mut self, uploads: &[Entry], changes: &[Change]) -> Result<()> {
        if !self.writable {
            return Err("file not writable: a rewrite would lose unreached data".into());
        }
        if let Some(c) = changes.iter().find(|c| {
            let rec = [c.table.clone(), vec![5], path_elem(c.record)];
            !c.delete && !uploads.iter().any(|e| e.path.starts_with(&rec))
        }) {
            return Err(format!("record {} was not uploaded", c.record));
        }
        let t = std::time::Instant::now();
        let all = self.behind.all;
        match self.commit_in_place(uploads, changes) {
            Ok(bytes) => {
                eprintln!("  commit in place built in {:?}", t.elapsed());
                self.write(bytes)?;
            }
            Err(e) => {
                eprintln!("  commit in place not possible ({e}): full rewrite");
                self.commit_rewrite(uploads, changes)?;
                // Only these records changed, rewritten or not.
                self.behind.all = all;
            }
        }
        self.touched(
            changes
                .iter()
                .filter_map(|c| Some((key_int(&c.table)?, c.record))),
        );
        Ok(())
    }

    /// Whether the file has the record `rec` (`[T].[5].[R]`), and the
    /// fields whose stored value `uploads` would change in it. `defs`: the
    /// table's fields.
    pub fn changed_fields(
        &self,
        uploads: &[Entry],
        rec: &[Vec<u8>],
        defs: &BTreeMap<u32, fmp12::schema::Field>,
    ) -> (bool, BTreeSet<u32>) {
        let old: BTreeMap<_, _> = fmstore::tree::scan_under(self.file.bytes(), rec)
            .unwrap_or_default()
            .into_iter()
            .collect();
        let new: BTreeMap<_, _> = uploads
            .iter()
            .filter(|e| e.path.starts_with(rec))
            .filter_map(entry_item)
            .collect();
        let fields = old
            .iter()
            .filter(|(k, v)| new.get(k) != Some(v))
            .chain(new.iter().filter(|(k, _)| !old.contains_key(k)))
            .filter_map(|(k, _)| fmstore::record::parse_field_key(k.full.get(rec.len())?))
            .map(|(f, _)| u32::from(f))
            // Not a field: the record's own values, its count among them.
            .filter(|f| defs.contains_key(f))
            .collect();
        (!old.is_empty(), fields)
    }

    /// Whether `uploads` gives `field` of the record `rec` the very value
    /// that another record of its table has, as a duplicated record does.
    // ponytail: reads the table's records once per field the account may
    // not modify; ask the index if large tables show it.
    pub fn copied(&self, uploads: &[Entry], rec: &[Vec<u8>], field: u32) -> bool {
        let table = &rec[..2];
        let of = |es: &mut dyn Iterator<Item = &Entry>| {
            let mut by: BTreeMap<Vec<u8>, BTreeSet<(Key, Vec<u8>)>> = BTreeMap::new();
            for (k, v) in es.filter_map(entry_item) {
                let f = k
                    .full
                    .get(3)
                    .and_then(|k| fmstore::record::parse_field_key(k));
                if f.is_some_and(|(f, _)| u32::from(f) == field) {
                    by.entry(k.full[2].clone())
                        .or_default()
                        .insert((k.full[3..].to_vec(), v));
                }
            }
            by
        };
        let new = of(&mut uploads.iter().filter(|e| e.path.starts_with(rec)));
        let old = of(&mut self.entries.iter().filter(|e| e.path.starts_with(table)));
        new.values().all(|n| old.values().any(|o| o == n))
    }

    /// The commit's file, written in place: the changed leaf items only
    /// (`fmstore::update::apply`), the record-id set edited entry by entry
    /// (`fmstore::postings`), the indexes updated for the changed records
    /// (`fmstore::index::update_indexes`).
    fn commit_in_place(&self, uploads: &[Entry], changes: &[Change]) -> Result<Vec<u8>> {
        use fmstore::postings as ps;
        use fmstore::tree::{ItemKey, lookup, scan_under};
        let b = self.file.bytes();
        let e = |e: &dyn std::fmt::Display| e.to_string();
        let mut ch = fmstore::update::Changes::new();
        let put = |en: &Entry, ch: &mut fmstore::update::Changes| -> Result<()> {
            let (k, v) = entry_item(en).ok_or("an uploaded item is not a leaf item")?;
            ch.insert(k, Some(v));
            Ok(())
        };
        let mut by_table: BTreeMap<&[u8], BTreeMap<u32, bool>> = BTreeMap::new();
        for c in changes {
            by_table
                .entry(&c.table)
                .or_default()
                .insert(c.record, c.delete);
        }
        let mut edited = Vec::new();
        for (t, recs) in by_table {
            let id = key_int(t).ok_or("bad table key")?;
            let p13 = vec![t.to_vec(), vec![13]];
            let old = fmp12::save::read_record_set(b, &p13)
                .map_err(|x| e(&x))?
                .filter(ps::is_valid)
                .ok_or("record-id set not in pieces")?;
            let mut set = old.clone();
            for (&r, &delete) in &recs {
                let rec = vec![t.to_vec(), vec![5], path_elem(r)];
                let items = scan_under(b, &rec).map_err(|x| e(&x))?;
                if !items.is_empty() != ps::set_ids(&old).contains(&r) {
                    return Err(format!("record {r} spelled otherwise"));
                }
                for (k, _) in items {
                    ch.insert(k, None);
                }
                if delete {
                    ps::remove_id(&mut set, r);
                    continue;
                }
                for x in uploads.iter().filter(|x| x.path.starts_with(&rec)) {
                    put(x, &mut ch)?;
                }
                ps::add_id(&mut set, r);
            }
            // The record-id set: only the entries that change.
            if set != old {
                let (was, now) = (ps::set_items(&old), ps::set_items(&set));
                for (k, _) in &was {
                    if !now.iter().any(|(n, _)| n == k) {
                        ch.insert(
                            ItemKey::value([&p13[..], std::slice::from_ref(k)].concat()),
                            None,
                        );
                    }
                }
                for (k, v) in now.into_iter().filter(|x| !was.contains(x)) {
                    ch.insert(ItemKey::value([&p13[..], &[k]].concat()), Some(v));
                }
            }
            for p in [vec![t.to_vec()], vec![t.to_vec(), vec![5]], p13] {
                ch.insert(ItemKey::marker(p), Some(Vec::new()));
            }
            let tp = vec![t.to_vec()];
            let last = lookup(b, &tp, &[0]).map_err(|x| e(&x))?;
            let last = last
                .and_then(|v| fmp12::save::read_counter(&v))
                .unwrap_or(0);
            let top = ps::set_ids(&set).last().copied().unwrap_or(0);
            put(
                &kv(&tp, 0, fmp12::save::counter_value(last.max(top))),
                &mut ch,
            )?;
            let cp = vec![vec![3], vec![16], vec![5], t.to_vec()];
            if let Some(v) = lookup(b, &cp, &[251]).map_err(|x| e(&x))?
                && let Ok(v) = <[u8; 4]>::try_from(v)
            {
                let n = u32::from_be_bytes(v).wrapping_add(1);
                put(&kv(&cp, 251, n.to_be_bytes().to_vec()), &mut ch)?;
            }
            edited.push((id, recs.into_keys().collect::<BTreeSet<u32>>()));
        }
        let mut out = b.to_vec();
        let layout = fmstore::update::Layout::default();
        fmstore::update::apply(&mut out, &ch, layout).map_err(|x| e(&x))?;
        for (t, recs) in edited {
            fmstore::index::update_indexes(&mut out, t, &recs, layout)
                .map_err(|x| format!("index of table {t}: {x:?}"))?;
        }
        Ok(out)
    }

    /// [`Store::commit`] by a full rewrite of the file.
    fn commit_rewrite(&mut self, uploads: &[Entry], changes: &[Change]) -> Result<()> {
        let mut entries = self.entries.clone();
        let mut touched: BTreeSet<Vec<u8>> = BTreeSet::new();
        for c in changes {
            let rec = vec![c.table.clone(), vec![5], path_elem(c.record)];
            entries.retain(|e| !e.path.starts_with(&rec));
            if !c.delete {
                entries.extend(uploads.iter().filter(|e| e.path.starts_with(&rec)).cloned());
            }
            touched.insert(c.table.clone());
        }
        for t in &touched {
            let tp = vec![t.clone()];
            let ids: BTreeSet<u32> = entries
                .iter()
                .filter(|e| {
                    e.path.len() == 3 && e.path[0] == *t && e.path[1] == [5] && e.item == [0x80]
                })
                .filter_map(|e| key_int(&e.path[2]))
                .collect();
            let p13 = vec![t.clone(), vec![13]];
            let old =
                fmp12::save::read_record_set(self.file.bytes(), &p13).map_err(|e| e.to_string())?;
            let set = fmstore::postings::edit_set(old, &ids);
            entries.retain(|e| e.path != p13);
            entries.push(mark(&p13));
            entries.extend(fmp12::save::id_set_entries(&p13, &set).map_err(|e| e.to_string())?);
            let last = self
                .value(&tp, 0)
                .and_then(|v| fmp12::save::read_counter(&v))
                .unwrap_or(0)
                .max(ids.last().copied().unwrap_or(0));
            set_kv(&mut entries, &tp, 0, fmp12::save::counter_value(last));
            let cp = vec![vec![3], vec![16], vec![5], t.clone()];
            if let Some(v) = self
                .value(&cp, 251)
                .and_then(|v| <[u8; 4]>::try_from(v).ok())
            {
                let n = u32::from_be_bytes(v).wrapping_add(1);
                set_kv(&mut entries, &cp, 251, n.to_be_bytes().to_vec());
            }
        }
        let tables: Vec<u32> = touched.iter().filter_map(|t| key_int(t)).collect();
        self.rewrite(entries, &tables)
    }

    /// Builds the file from `entries`, rebuilds the indexes of `tables`,
    /// checks the result and replaces the file on disk atomically.
    pub(crate) fn rewrite(&mut self, mut entries: Vec<Entry>, tables: &[u32]) -> Result<()> {
        if !self.writable {
            return Err("file not writable: a rewrite would lose unreached data".into());
        }
        // The last check before the file is replaced: `[2]` describes the
        // file itself.
        if !entries
            .iter()
            .any(|e| e.path == [vec![2]] && e.item != [0x80])
        {
            return Err("the change removes the file's own node [2]".into());
        }
        write::sort(&mut entries);
        let header = &self.file.bytes()[..fmp12::SECTOR];
        let mut bytes = write::build(header, &entries).map_err(|e| e.to_string())?;
        for &t in tables {
            fmstore::index::rebuild_indexes(&mut bytes, t, fmstore::update::Layout::default())
                .map_err(|e| format!("index of table {t}: {e:?}"))?;
        }
        self.save(bytes)
    }

    /// The whole file becomes `bytes`, whose changes the shared database
    /// already holds (a server script's save).
    pub(crate) fn replace(&mut self, bytes: Vec<u8>) -> Result<()> {
        self.write(bytes)
    }

    /// Records the shared database is to read again.
    fn touched(&mut self, records: impl IntoIterator<Item = (u32, u32)>) {
        self.behind.records.extend(records);
        // ponytail: past this many, a full load is as cheap as the re-reads.
        if self.behind.records.len() > 10_000 {
            self.behind.all = true;
        }
    }

    /// The last record id handed out for `table` (`CREATE_RECORD`), 0 if
    /// none.
    pub(crate) fn allocated_record(&self, table: u32) -> u32 {
        let node = vec![path_elem(table)];
        self.allocated.get(&node).copied().unwrap_or(0)
    }

    /// [`Store::write`] of a change the shared database must load again.
    fn save(&mut self, bytes: Vec<u8>) -> Result<()> {
        self.behind.all = true;
        self.write(bytes)
    }

    /// Checks the new file, replaces the one on disk atomically (a copy
    /// written beside it, then renamed over it) and reloads.
    fn write(&mut self, bytes: Vec<u8>) -> Result<()> {
        if !self.writable {
            return Err("file not writable: it holds leaves the index does not reach".into());
        }
        let t = std::time::Instant::now();
        // An encrypted file stays encrypted (SEC-04).
        let file = self.file.replaced(bytes).map_err(|e| e.to_string())?;
        if file.unreached_leaves() != 0 {
            return Err("rebuilt file does not reach all its leaves".into());
        }
        let encrypted = file
            .is_encrypted()
            .then(|| file.to_disk(file.bytes().to_vec()))
            .transpose()
            .map_err(|e| e.to_string())?;
        let tmp = self.path.with_extension("fmp12.tmp");
        let write_all = || -> std::io::Result<()> {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(encrypted.as_deref().unwrap_or(file.bytes()))?;
            f.sync_all()?;
            std::fs::rename(&tmp, &self.path)
        };
        let checked = t.elapsed();
        write_all().map_err(|e| format!("{}: {e}", self.path.display()))?;
        let written = t.elapsed();
        let len = encrypted.as_ref().map_or(file.bytes().len(), |e| e.len());
        crate::logs::disk(written - checked, len as u64, true);
        self.file = std::sync::Arc::new(file);
        // ponytail: every entry is read again (about 0.1 s for 40 000
        // records in release); update the changed entries only if it shows.
        let r = self.reload();
        eprintln!(
            "  save: checked {checked:?}, written {written:?}, reloaded {:?}",
            t.elapsed()
        );
        r
    }
}

/// Removes the values of field `f` (every repetition, inline or long)
/// from the record node `rec`.
fn remove_values(entries: &mut Vec<Entry>, rec: &[Vec<u8>], f: u32) {
    let long = [rec.to_vec(), vec![fmp12::save::path_elem(f)]].concat();
    entries.retain(|e| {
        !e.path.starts_with(&long)
            && !(e.path == rec
                && matches!(fmp12::chunk::parse(&e.item).ok().as_deref(),
                    Some([Chunk::Kv { key, .. }]) if fmp12::schema::split_rep_key(*key).0 == f))
    });
}

/// Adds 1 to a record's modification count (key 252).
fn bump(entries: &mut Vec<Entry>, rec: &[Vec<u8>]) {
    let n = kv_len_int(entries, rec, 252) + 1;
    set_kv(entries, rec, 252, fmp12::save::len_int(n));
}

/// A node marker.
pub(crate) fn mark(path: &[Vec<u8>]) -> Entry {
    Entry {
        path: path.to_vec(),
        item: vec![0x80],
    }
}

/// Value `key` of the node at `path` in `entries`, as a length-prefixed
/// integer (0 when missing).
pub(crate) fn kv_len_int(entries: &[Entry], path: &[Vec<u8>], key: u32) -> u64 {
    entries
        .iter()
        .filter(|e| e.path == path)
        .find_map(|e| match fmp12::chunk::parse(&e.item).ok()?.first() {
            Some(Chunk::Kv { key: k, data }) if *k == key => fmp12::save::read_len_int(data),
            _ => None,
        })
        .unwrap_or(0)
}

/// Removes value `key` of the node at `path`.
pub(crate) fn remove_kv(entries: &mut Vec<Entry>, path: &[Vec<u8>], key: u32) {
    entries.retain(|e| {
        e.path != path
            || !matches!(fmp12::chunk::parse(&e.item).ok().as_deref(), Some([Chunk::Kv { key: k, .. }]) if *k == key)
    });
}

/// Sets value `key` of the node at `path`, replacing the old one.
pub(crate) fn set_kv(entries: &mut Vec<Entry>, path: &[Vec<u8>], key: u32, data: Vec<u8>) {
    remove_kv(entries, path, key);
    entries.push(Entry {
        path: path.to_vec(),
        item: write::encode(&Item::Kv { key, data }),
    });
}

/// The record ids of a set written as `items` (a table's `[T].[13]`, an
/// index key, a found set): single ids and bitmap pieces (REC-01 v1.2).
pub fn ids_in<'a>(items: impl IntoIterator<Item = &'a [u8]>) -> BTreeSet<u32> {
    use fmstore::stream::Event;
    let values: Vec<(Vec<u8>, Vec<u8>)> = items
        .into_iter()
        .flat_map(|b| fmstore::stream::decode(b).unwrap_or_default())
        .filter_map(|i| match i.event {
            Event::Value { key, value, .. } => Some((key, value)),
            _ => None,
        })
        .collect();
    fmstore::postings::parse_set(values.iter().map(|(k, v)| (k, v)))
        .map(|s| fmstore::postings::set_ids(&s))
        .unwrap_or_default()
}

/// The entries of the record-id set `ids` at `path`, laid out afresh.
pub fn id_set_entries(path: &[Vec<u8>], ids: &BTreeSet<u32>) -> Vec<Entry> {
    fmp12::save::id_set_entries(path, &fmstore::postings::grid_set(ids)).unwrap_or_default()
}

/// The union of the record-id sets held by `es`.
fn id_sets<'a>(es: impl Iterator<Item = &'a Entry>) -> BTreeSet<u32> {
    ids_in(es.map(|e| e.item.as_slice()))
}

/// Value `key` of the node at `path`, as an entry.
fn kv(path: &[Vec<u8>], key: u32, data: Vec<u8>) -> Entry {
    Entry {
        path: path.to_vec(),
        item: write::encode(&Item::Kv { key, data }),
    }
}

/// The key and value of an item, as spelled.
pub(crate) fn key_value(item: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    use fmstore::stream::Event;
    match fmstore::stream::decode(item).ok()?.pop()?.event {
        Event::Value { key, value, .. } => Some((key, value)),
        _ => None,
    }
}

/// The leaf item an entry holds: a marker, or one value.
pub(crate) fn entry_item(e: &Entry) -> Option<(fmstore::tree::ItemKey, Vec<u8>)> {
    use fmstore::stream::Event;
    use fmstore::tree::ItemKey;
    if e.item == [0x80] {
        return Some((ItemKey::marker(e.path.clone()), Vec::new()));
    }
    match fmstore::stream::decode(&e.item).ok()?.as_slice() {
        [i] => match &i.event {
            Event::Value { key, value, .. } => Some((
                ItemKey::value([&e.path[..], std::slice::from_ref(key)].concat()),
                value.clone(),
            )),
            _ => None,
        },
        _ => None,
    }
}

/// The index keys of one stored value, as (sub-index, key): words and
/// whole values for text, a typed key read in the file's formats for
/// numbers, dates and times.
pub fn index_keys(
    text: &str,
    ty: fmp12::schema::DataType,
    lang: fmstore::index::Lang,
    loc: &cal02::Locale,
) -> Vec<(u8, Vec<u8>)> {
    use fmp12::schema::DataType as D;
    use fmstore::fields::DataType as T;
    use fmstore::index as ix;
    let typed = |t| {
        ix::typed_keys(text, t, loc)
            .into_iter()
            .map(|k| (0, k))
            .collect()
    };
    match ty {
        D::Text if text.is_empty() => vec![(0, ix::EMPTY_KEY.to_vec())],
        D::Text => ix::value_keys(text, lang)
            .map(|ks| ks.into_iter().map(|(s, k)| (s.byte(), k)).collect())
            .unwrap_or_default(),
        D::Number => typed(T::Number),
        D::Date => typed(T::Date),
        D::Time => typed(T::Time),
        D::Timestamp => typed(T::Timestamp),
        _ => Vec::new(),
    }
}

/// Path components spelled as `len bytes` pairs (no total).
pub fn components(mut b: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Some((&n, rest)) = b.split_first() {
        let Some(c) = rest.get(..usize::from(n)) else {
            break;
        };
        out.push(c.to_vec());
        b = &rest[usize::from(n)..];
    }
    out
}

/// Entries as a stream relative to their first `base` path components:
/// moves between paths as pops and pushes, then a pop per level left
/// and one more for the base itself (commands.md, `0x5A` replies).
pub fn stream<'a>(es: impl Iterator<Item = &'a Entry>, base: usize) -> Vec<u8> {
    stream_marks(es, base).0
}

/// [`stream`] and the offset where each entry starts, so that a long
/// stream can be sent in pieces that end between entries.
pub fn stream_marks<'a>(es: impl Iterator<Item = &'a Entry>, base: usize) -> (Vec<u8>, Vec<usize>) {
    let mut out = Vec::new();
    let mut marks = Vec::new();
    let mut prev: &[Vec<u8>] = &[];
    for e in es {
        marks.push(out.len());
        let rel = &e.path[base..];
        let common = prev.iter().zip(rel).take_while(|(a, b)| a == b).count();
        out.extend(std::iter::repeat_n(0x40, prev.len() - common));
        for c in &rel[common..] {
            push_code(c, &mut out);
        }
        out.extend_from_slice(&e.item);
        prev = rel;
    }
    out.extend(std::iter::repeat_n(0x40, prev.len() + 1));
    (out, marks)
}

/// Push of one path component.
pub fn push_code(c: &[u8], out: &mut Vec<u8>) {
    match c.len() {
        1 => out.push(0x20),
        2 => out.push(0x28),
        3 => out.push(0x30),
        n => out.extend_from_slice(&[0x38, n as u8]),
    }
    out.extend_from_slice(c);
}

/// What a copied path component takes besides its octets.
const COMPONENT: usize = 48;
/// What a decoded instruction takes besides its path and its value.
const INSTRUCTION: usize = 64;
/// The memory one client stream may take once decoded.
const DECODED: usize = 96 << 20;

/// Refuses a client's stream, to be read under `base`, that would take far
/// more memory than its own size: the path, `base` included, is copied for
/// each instruction, so long keys and pushes that are never popped are paid
/// many times over. Damaged streams pass: decoding refuses them.
pub fn check_stream(base: &[Vec<u8>], b: &[u8]) -> Result<()> {
    let root: usize = base.iter().map(|c| c.len() + COMPONENT).sum();
    // The path: whether each component was pushed with a flag, as a value
    // with a flag pops through those, and the memory a copy down to it takes.
    let mut path: Vec<(bool, usize)> = Vec::new();
    let (mut at, mut cost) = (0, 0);
    let byte = |i: usize| b.get(i).copied().map_or(0, usize::from);
    while let Some(&op) = b.get(at) {
        let size = path.last().map_or(root, |p| p.1);
        cost += INSTRUCTION + size;
        if cost > DECODED {
            return Err(format!("a stream of {} octets nests too deep", b.len()));
        }
        at += 1;
        let flags = op & 0xC0 != 0;
        match op {
            0x40 => {
                path.pop();
            }
            0x80 => {}
            _ => {
                let key = match op >> 3 & 3 {
                    3 => 1 + byte(at),
                    n => usize::from(n) + 1,
                };
                at += key;
                if op & 0x20 != 0 {
                    path.push((flags, size + key + COMPONENT));
                } else {
                    at += match op & 7 {
                        n @ 0..=2 => usize::from(n),
                        n @ 3..=5 => 2 * usize::from(n) - 2,
                        6 => 1 + byte(at),
                        _ => 2 + (byte(at) << 8 | byte(at + 1)),
                    };
                    while flags && path.pop().is_some_and(|p| p.0) {}
                }
            }
        }
    }
    Ok(())
}

/// A stream sent by the client, as entries under `base`.
pub fn parse_stream(base: &[Vec<u8>], b: &[u8]) -> Result<Vec<Entry>> {
    check_stream(base, b)?;
    // Drop the closing pops that go above the stream's own root.
    let mut depth: i32 = 0;
    let mut end = b.len();
    for (c, raw) in fmp12::chunk::parse_spans(b).map_err(|e| e.to_string())? {
        match c {
            Chunk::Push(_) => depth += 1,
            Chunk::Pop => {
                depth -= 1;
                if depth < 0 {
                    end = raw.as_ptr() as usize - b.as_ptr() as usize;
                    break;
                }
            }
            _ => {}
        }
    }
    let es = write::leaf_entries(&b[..end]).map_err(|e| e.to_string())?;
    Ok(es
        .into_iter()
        .map(|mut e| {
            e.path.splice(0..0, base.iter().cloned());
            e
        })
        .collect())
}

/// A serial value moved on by `step`: the last run of digits is
/// incremented, keeping its width (`INV009` → `INV010`).
fn increment(s: &str, step: u32) -> String {
    let end = s.rfind(|c: char| c.is_ascii_digit()).map_or(0, |i| i + 1);
    let start = s[..end]
        .rfind(|c: char| !c.is_ascii_digit())
        .map_or(0, |i| i + 1);
    let digits = &s[start..end];
    let Ok(n) = digits.parse::<u128>() else {
        return s.to_string();
    };
    let next = (n + u128::from(step)).to_string();
    let pad = digits.len().saturating_sub(next.len());
    format!("{}{}{}{}", &s[..start], "0".repeat(pad), next, &s[end..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serials_increment() {
        assert_eq!(increment("6", 1), "7");
        assert_eq!(increment("INV009", 1), "INV010");
        assert_eq!(increment("A9b", 2), "A11b");
        assert_eq!(increment("x", 1), "x");
    }

    #[test]
    fn streams_round_trip() {
        let base = vec![vec![0x80, 0x01], vec![5]];
        // commands.md `0x0E`: record 5 of the first table, as uploaded.
        let up = crate::auth::tests::hex(
            "20 05 80 01 06 6f 06 07 07 18 3b 28 38 3b 28 3b 06 08 09 19 3b 37 38 28 33 3e
             3d 3f 06 09 09 6b 6b 75 6d 75 6b 63 69 63 02 fc 01 01 40 40",
        );
        let es = parse_stream(&base, &up).unwrap_or_default();
        assert_eq!(es.len(), 6);
        assert_eq!(es[0].path, [vec![0x80, 1], vec![5], vec![5]]);
        assert_eq!(es[0].item, [0x80]);
        let rec = &base.iter().cloned().chain([vec![5]]).collect::<Vec<_>>();
        // Downloaded back as `0x5A` sends it: marker first, one pop more.
        let s = stream(es.iter(), rec.len());
        assert_eq!(s, up[2..up.len() - 1]);
        assert_eq!(s.last(), Some(&0x40));
    }

    /// 100 000 pushes in 200 KB: refused at once, not decoded into
    /// gigabytes of paths.
    #[test]
    fn deeply_nested_streams_are_refused() {
        assert!(parse_stream(&[], &[0x20, 1].repeat(100_000)).is_err());
        // Values stored deep down cost the same.
        let deep = [[0x20, 1].repeat(200), [0x01, 1, 1].repeat(50_000)].concat();
        assert!(parse_stream(&[], &deep).is_err());
        // Long keys count by their octets.
        let key = [&[0x38, 255][..], &[7; 255]].concat();
        let long = [key.repeat(100), [0x01, 1, 1].repeat(5_000)].concat();
        assert!(parse_stream(&[], &long).is_err());
        // Many short branches are not deep, whichever way they are popped.
        for one in [&[0x20, 1, 0x80, 0x40][..], &[0x20, 1, 0x41, 1, 1]] {
            let b = [&[0x20, 5][..], &one.repeat(100_000)].concat();
            assert!(check_stream(&[], &b).is_ok());
        }
    }

    #[test]
    fn ids_of_components() {
        assert_eq!(components(&[2, 0x80, 2]), [vec![0x80, 2]]);
        assert_eq!(components(&[1, 6, 2, 0x80]), [vec![6]]);
    }

    /// NET-16: a record changed since the client cached it is listed in
    /// the `0x59` reply with value 1, not the host's count; an unchanged
    /// one is not listed (client-cache.md §3.2).
    #[test]
    fn compare_mod_counts_lists_changed_records_as_1() {
        let s = crate::calc::sample::build("stale");
        let st = Store::open(&s.path).unwrap_or_else(|e| panic!("{e}"));
        let rec = st
            .entries
            .iter()
            .map(|e| &e.path)
            .find(|p| {
                p.len() == 3 && p[1] == [5] && fmp12::path_int(&p[0]).is_some_and(|t| t >= 128)
            })
            .unwrap_or_else(|| panic!("no record"))
            .clone();
        let count = st.len_int(&rec, 252);
        let r = fmp12::path_int(&rec[2]).unwrap_or_default();
        let node = rec[..2].to_vec();
        let cached = |n: u64| {
            vec![Entry {
                path: node.clone(),
                item: write::encode(&Item::Kv {
                    key: r,
                    data: fmp12::save::len_int(n),
                }),
            }]
        };
        let listed = |b: Vec<u8>| -> Vec<Option<u64>> {
            parse_stream(&[], &b)
                .unwrap_or_default()
                .iter()
                .filter(|e| e.path == node)
                .filter_map(|e| match fmp12::chunk::parse(&e.item).ok()?.first()? {
                    Chunk::Kv { key, data } if *key == r => Some(fmp12::save::read_len_int(data)),
                    _ => None,
                })
                .collect()
        };
        assert_eq!(listed(st.stale(&cached(count))), []);
        assert_eq!(listed(st.stale(&cached(count + 5))), [Some(1)]);
    }

    #[test]
    fn update_table_computes_stored_calculations() {
        let s = crate::calc::sample::build("update");
        let mut st = Store::open(&s.path).unwrap_or_else(|e| panic!("{e}"));
        let t = fmp12::save::path_elem(s.table);
        let up = |st: &Store| st.values(&t, s.up).map(|v| v.2).unwrap_or_default();
        assert!(up(&st).values().all(String::is_empty));
        // The pending change FileMaker Pro uploads with a new stored
        // calculation (schema.md §4): flags c0.
        let pending = vec![t.clone(), vec![3], vec![1], vec![253]];
        let flags = Entry {
            path: pending.clone(),
            item: write::encode(&Item::Kv {
                key: s.up,
                data: 0xc0u32.to_be_bytes().to_vec(),
            }),
        };
        st.upload(&pending, Upload::Replace(vec![mark(&pending), flags]))
            .unwrap_or_else(|e| panic!("{e}"));
        let before = st.len_int(&[t.clone(), vec![5], vec![1]], 252);
        assert_eq!(st.update_table(&t), Ok(true));
        assert_eq!(
            up(&st).values().collect::<Vec<_>>(),
            ["ADA", "GRACE", "ALAN"]
        );
        // Each record's modification count goes up by one.
        assert_eq!(st.len_int(&[t.clone(), vec![5], vec![1]], 252), before + 1);
        assert!(!st.entries.iter().any(|e| e.path.starts_with(&pending)));
    }

    /// SEC-04: an encrypted file opens with its password only, and a
    /// write leaves it encrypted, with the change.
    #[test]
    fn encrypted_file_stays_encrypted() {
        let ok = |r: Result<()>| r.unwrap_or_else(|e| panic!("{e}"));
        let s = crate::calc::sample::build("ear");
        let mut f = fmp12::File::open(&s.path).unwrap_or_else(|e| panic!("{e}"));
        let enc = fmp12::new_encryption("Ear pass 1", "", "x").unwrap_or_else(|e| panic!("{e}"));
        f.set_encryption(Some(enc));
        let disk = f
            .to_disk(f.bytes().to_vec())
            .unwrap_or_else(|e| panic!("{e}"));
        ok(std::fs::write(&s.path, disk).map_err(|e| e.to_string()));
        assert!(Store::open(&s.path).is_err());
        assert!(Store::open_with(&s.path, Some("Ear pass 2")).is_err());
        let mut st =
            Store::open_with(&s.path, Some("Ear pass 1")).unwrap_or_else(|e| panic!("{e}"));
        assert!(st.is_encrypted());
        let t = fmp12::save::path_elem(s.table);
        let pending = vec![t.clone(), vec![3], vec![1], vec![253]];
        let flags = Entry {
            path: pending.clone(),
            item: write::encode(&Item::Kv {
                key: s.up,
                data: 0xc0u32.to_be_bytes().to_vec(),
            }),
        };
        ok(st.upload(&pending, Upload::Replace(vec![mark(&pending), flags])));
        assert_eq!(st.update_table(&t), Ok(true));
        let bytes = std::fs::read(&s.path).unwrap_or_default();
        assert!(fmp12::ear::is_encrypted(&bytes));
        let back = Store::open_with(&s.path, Some("Ear pass 1")).unwrap_or_else(|e| panic!("{e}"));
        let up = back.values(&t, s.up).map(|v| v.2).unwrap_or_default();
        assert_eq!(up.values().collect::<Vec<_>>(), ["ADA", "GRACE", "ALAN"]);
        // A locked stand-in has no accounts and is never written.
        let locked = Store::locked(&s.path).unwrap_or_else(|e| panic!("{e}"));
        assert!(!locked.writable && locked.security.accounts.is_empty());
    }
}
