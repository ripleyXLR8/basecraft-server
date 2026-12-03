//! A hosted `.fmp12` file as the key/value tree that travels on the wire
//! (docs/protocol/architecture.md §3), read and written with BaseCraft's
//! `fmp12` crate.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use fmp12::Chunk;
use fmp12::security::Security;
use fmp12::write::{self, Entry, Item};

use crate::find;
use crate::stack::Key;

/// What a download finds under a key.
#[derive(Debug, PartialEq, Eq)]
pub enum Found {
    /// The entries under the key, as a stream relative to it.
    Node(Vec<u8>),
    /// The key names one value of its parent node.
    Value(Vec<u8>),
    Missing,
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
    file: fmp12::File,
    pub entries: Vec<Entry>,
    pub security: Security,
    /// `[2]` key 254, which the LOGIN key mixes in (authentication.md §3.2).
    pub file_value: u32,
    /// False when a rewrite could lose data (leaves the index does not reach).
    pub writable: bool,
    /// Record ids handed out by `CREATE_RECORD`, per table.
    allocated: BTreeMap<Vec<u8>, u32>,
    /// Locks held, by key: owner (a connection) and lock type.
    pub locks: BTreeMap<Key, (u64, u16)>,
    /// Field indexes read or computed for finds, by (table, field); cleared
    /// when the file changes.
    indexes: BTreeMap<(Vec<u8>, u32), find::Index>,
}

/// A field's type, index language and stored texts by record id.
pub type Values = (
    fmp12::schema::DataType,
    fmstore::index::Lang,
    BTreeMap<u32, String>,
);

/// A parse error, a refused write, or an I/O error, as text for the log.
pub type Result<T> = std::result::Result<T, String>;

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        let file = fmp12::File::open(path).map_err(|e| e.to_string())?;
        let mut s = Store {
            path: path.to_path_buf(),
            file,
            entries: Vec::new(),
            security: Security::default(),
            file_value: 0,
            writable: false,
            allocated: BTreeMap::new(),
            locks: BTreeMap::new(),
            indexes: BTreeMap::new(),
        };
        s.reload()?;
        Ok(s)
    }

    fn reload(&mut self) -> Result<()> {
        self.entries = write::entries(&self.file).map_err(|e| e.to_string())?;
        self.writable = self.file.unreached_leaves() == 0;
        self.indexes.clear();
        self.security = Security::load(&self.file).map_err(|e| e.to_string())?;
        self.file_value = self
            .value(&[vec![2]], 254)
            .and_then(|v| v.try_into().ok())
            .map_or(0, u32::from_be_bytes);
        Ok(())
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
        let under: Vec<&Entry> = self
            .entries
            .iter()
            .filter(|e| e.path.starts_with(key))
            .collect();
        if !under.is_empty() {
            return Found::Node(stream(under.into_iter(), key.len()));
        }
        match key.split_last() {
            Some((last, parent)) => fmp12::path_int(last)
                .and_then(|k| self.value(parent, k))
                .map_or(Found::Missing, Found::Value),
            None => Found::Missing,
        }
    }

    /// The records `ids` of the node `base` (e.g. `[129].[5]`) in one stream.
    pub fn download_list(&self, base: &Key, ids: &BTreeSet<u32>) -> Vec<u8> {
        let es = self.entries.iter().filter(|e| {
            e.path.starts_with(base)
                && match e.path.get(base.len()) {
                    None => e.item == [0x80],
                    Some(c) => fmp12::path_int(c).is_some_and(|r| ids.contains(&r)),
                }
        });
        stream(es, base.len())
    }

    /// Record ids of `[T].[13]`.
    pub fn all_records(&self, table: &[u8]) -> BTreeSet<u32> {
        let p13 = [table.to_vec(), vec![13]];
        id_sets(self.entries.iter().filter(|e| e.path == p13))
    }

    /// Runs a find program (QUERY); the reply stream (find.rs).
    pub fn query(&mut self, program: &[Entry]) -> Vec<u8> {
        find::run(self, program)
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

    /// Each record's stored value of `field` of `table` (repetition 1),
    /// with the field's type and index language. An unstored calculation
    /// has no stored value.
    pub fn values(&self, table: &[u8], field: u32) -> Option<Values> {
        let t = fmp12::path_int(table)?;
        let tables = fmp12::schema::tables(&self.file).ok()?;
        let tbl = tables.iter().find(|x| x.id == t)?;
        let def = tbl.fields.get(&field)?;
        if def.kind() == fmp12::schema::FieldKind::Calculated && !def.stored() {
            eprintln!("  field {field}: an unstored calculation, not evaluated");
        }
        let lang = u16::try_from(def.language())
            .ok()
            .and_then(fmstore::index::Lang::from_w3)
            .unwrap_or(fmstore::index::Lang::English);
        let out = fmp12::schema::records(&self.file, tbl)
            .ok()?
            .into_iter()
            .map(|(id, mut rec)| (id, rec.remove(&field).unwrap_or_default()))
            .collect();
        Some((def.data_type(), lang, out))
    }

    /// Index keys of every record, as FileMaker builds them: words and
    /// whole values for text, typed keys read in the file's formats for
    /// numbers, dates and times.
    fn computed_index(&self, table: &[u8], field: u32) -> find::Index {
        use fmp12::schema::DataType as D;
        use fmstore::fields::DataType as T;
        use fmstore::index as ix;
        let mut idx = find::Index::new();
        let (Some((ty, lang, values)), Ok(loc)) =
            (self.values(table, field), fmp12::schema::locale(&self.file))
        else {
            return idx;
        };
        let loc = cal02::Locale {
            decimal: loc.decimal,
            // ponytail: year-first files read as day-first.
            month_first: loc.date_order == fmp12::schema::DateOrder::Mdy,
        };
        for (id, text) in values {
            let typed = |t| {
                ix::typed_keys(&text, t, &loc)
                    .into_iter()
                    .map(|k| (0, k))
                    .collect()
            };
            let keys: Vec<(u8, Vec<u8>)> = match ty {
                D::Text if text.is_empty() => vec![(0, ix::EMPTY_KEY.to_vec())],
                D::Text => ix::value_keys(&text, lang)
                    .map(|ks| ks.into_iter().map(|(s, k)| (s.byte(), k)).collect())
                    .unwrap_or_default(),
                D::Number => typed(T::Number),
                D::Date => typed(T::Date),
                D::Time => typed(T::Time),
                D::Timestamp => typed(T::Timestamp),
                _ => Vec::new(),
            };
            for k in keys {
                idx.entry(k).or_default().insert(id);
            }
        }
        idx
    }

    /// A new record id for `table` (`[T]` key 0 is the last one used).
    pub fn new_record_id(&mut self, table: &[u8]) -> u32 {
        let stored = self
            .value(&[table.to_vec()], 0)
            .and_then(|v| fmp12::save::read_len_int(&v))
            .unwrap_or(0) as u32;
        let a = self.allocated.entry(table.to_vec()).or_insert(0);
        *a = (*a).max(stored) + 1;
        *a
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
        let path = vec![
            table.to_vec(),
            vec![3],
            vec![5],
            fmp12::save::path_elem(field),
        ];
        let mut entries = self.entries.clone();
        let item = write::encode(&Item::Kv {
            key: 12,
            data: fmp12::save::encode_text(&next),
        });
        let is12 = |e: &Entry| {
            e.path == path
                && matches!(
                    fmp12::chunk::parse(&e.item).ok().as_deref(),
                    Some([Chunk::Kv { key: 12, .. }])
                )
        };
        entries.retain(|e| !is12(e));
        entries.push(Entry { path, item });
        self.rewrite(entries, &[])?;
        Ok(value)
    }

    /// Replaces the sub-tree at `key` with `content` (absolute paths).
    pub fn replace(&mut self, key: &Key, content: Vec<Entry>) -> Result<()> {
        let mut entries = self.entries.clone();
        entries.retain(|e| !e.path.starts_with(key));
        entries.extend(content);
        self.rewrite(entries, &[])
    }

    /// Applies a commit: each changed record's sub-tree is replaced by its
    /// uploaded entries (absolute paths) or removed, then the record-id
    /// set, the last record id and the table's change counter follow, and
    /// the table's indexes are rebuilt.
    pub fn commit(&mut self, uploads: &[Entry], changes: &[Change]) -> Result<()> {
        let mut entries = self.entries.clone();
        let mut touched: BTreeSet<Vec<u8>> = BTreeSet::new();
        for c in changes {
            let rec = vec![c.table.clone(), vec![5], fmp12::save::path_elem(c.record)];
            entries.retain(|e| !e.path.starts_with(&rec));
            if !c.delete {
                let new: Vec<Entry> = uploads
                    .iter()
                    .filter(|e| e.path.starts_with(&rec))
                    .cloned()
                    .collect();
                if new.is_empty() {
                    return Err(format!("record {} was not uploaded", c.record));
                }
                entries.extend(new);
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
                .filter_map(|e| fmp12::path_int(&e.path[2]))
                .collect();
            let p13 = vec![t.clone(), vec![13]];
            entries.retain(|e| e.path != p13 || e.item == [0x80]);
            if !entries.iter().any(|e| e.path == p13) {
                entries.push(Entry {
                    path: p13.clone(),
                    item: vec![0x80],
                });
            }
            if let Some(item) = fmp12::save::id_set(&ids) {
                entries.push(Entry { path: p13, item });
            }
            let last = self
                .value(&tp, 0)
                .and_then(|v| fmp12::save::read_len_int(&v))
                .unwrap_or(0)
                .max(ids.last().copied().unwrap_or(0).into());
            set_kv(&mut entries, &tp, 0, fmp12::save::len_int(last));
            let cp = vec![vec![3], vec![16], vec![5], t.clone()];
            if let Some(v) = self
                .value(&cp, 251)
                .and_then(|v| <[u8; 4]>::try_from(v).ok())
            {
                let n = u32::from_be_bytes(v).wrapping_add(1);
                set_kv(&mut entries, &cp, 251, n.to_be_bytes().to_vec());
            }
        }
        let tables: Vec<u32> = touched.iter().filter_map(|t| fmp12::path_int(t)).collect();
        self.rewrite(entries, &tables)
    }

    /// Builds the file from `entries`, rebuilds the indexes of `tables`,
    /// checks the result and replaces the file on disk atomically.
    fn rewrite(&mut self, mut entries: Vec<Entry>, tables: &[u32]) -> Result<()> {
        if !self.writable {
            return Err("file not writable: a rewrite would lose unreached data".into());
        }
        write::sort(&mut entries);
        let header = &self.file.bytes()[..fmp12::SECTOR];
        let mut bytes = write::build(header, &entries);
        for &t in tables {
            fmstore::index::rebuild_indexes(&mut bytes, t, fmstore::update::Layout::default())
                .map_err(|e| format!("index of table {t}: {e:?}"))?;
        }
        let file = fmp12::File::from_bytes(bytes).map_err(|e| e.to_string())?;
        if file.unreached_leaves() != 0 {
            return Err("rebuilt file does not reach all its leaves".into());
        }
        let tmp = self.path.with_extension("fmp12.tmp");
        let write_all = || -> std::io::Result<()> {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(file.bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, &self.path)
        };
        write_all().map_err(|e| format!("{}: {e}", self.path.display()))?;
        self.file = file;
        self.reload()
    }
}

/// Sets value `key` of the node at `path`, replacing the old one.
fn set_kv(entries: &mut Vec<Entry>, path: &[Vec<u8>], key: u32, data: Vec<u8>) {
    entries.retain(|e| {
        e.path != path
            || !matches!(fmp12::chunk::parse(&e.item).ok().as_deref(), Some([Chunk::Kv { key: k, .. }]) if *k == key)
    });
    entries.push(Entry {
        path: path.to_vec(),
        item: write::encode(&Item::Kv { key, data }),
    });
}

/// The union of the record-id sets held by `es`.
fn id_sets<'a>(es: impl Iterator<Item = &'a Entry>) -> BTreeSet<u32> {
    es.filter_map(|e| fmp12::chunk::parse(&e.item).ok())
        .flatten()
        .flat_map(|c| fmp12::save::read_id_set(&c))
        .collect()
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
    let mut out = Vec::new();
    let mut prev: &[Vec<u8>] = &[];
    for e in es {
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
    out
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

/// A stream sent by the client, as entries under `base`.
pub fn parse_stream(base: &[Vec<u8>], b: &[u8]) -> Result<Vec<Entry>> {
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

    #[test]
    fn ids_of_components() {
        assert_eq!(components(&[2, 0x80, 2]), [vec![0x80, 2]]);
        assert_eq!(components(&[1, 6, 2, 0x80]), [vec![6]]);
    }
}
