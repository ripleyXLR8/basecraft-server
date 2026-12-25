//! Container data on the host (docs/protocol/containers.md): the table's
//! container store `[T].[31]`, uploads (`UPLOAD_BINARY`), use counts
//! (`ADJUST_REFCOUNT`) and files kept outside the database (open and
//! secure storage, in `RC_Data_FMS/<file>/` next to the hosted file).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use fmp12::Chunk;
use fmp12::containers::{Storage, Stored};
use fmp12::save::{kv_raw, len_int, path_elem};
use fmp12::write::{Entry, Item};

use crate::rights::View;
use crate::stack::Key;
use crate::store::{Result, Store, kv_len_int, mark, set_kv};

/// Streams above this size are stored in 1000-octet slices under
/// `[id].[tag]`, as FileMaker does.
const INLINE_MAX: usize = 1000;

/// Error code of an upload whose content the store already holds: the
/// reply names the existing id (containers.md §2).
pub const ALREADY_STORED: u16 = 4102;

/// Folder of a hosted file's external container data, as FileMaker
/// Server keeps it: `RC_Data_FMS/<file name without extension>/`.
pub fn hosting_dir(file: &Path) -> PathBuf {
    let stem = file
        .file_stem()
        .map(|s| s.to_os_string())
        .unwrap_or_default();
    file.with_file_name("RC_Data_FMS").join(stem)
}

/// `rel` under `base`, refused when a component could leave `base`
/// (`..`, a drive, a root, a backslash): the client names these folders.
pub fn safe_join(base: &Path, rel: &str) -> Option<PathBuf> {
    let mut p = base.to_path_buf();
    for c in rel.split('/').filter(|c| !c.is_empty()) {
        if c == "." || c == ".." || c.contains(['\\', ':', '\0']) {
            return None;
        }
        p.push(c);
    }
    Some(p)
}

/// The streams of an uploaded container, by tag: inline values
/// (`KvLong`) and values sliced under `[tag]` (key 0 the size, keys 1…
/// the slices). `[32]` names data uploaded beforehand over HTTPS: the
/// streams it lists (empty values named by their tag) and, at key 130,
/// the upload folder (containers.md §6).
pub fn streams(item: &[Entry]) -> (BTreeMap<[u8; 4], Vec<u8>>, Option<Uploaded>) {
    let mut out: BTreeMap<[u8; 4], Vec<u8>> = BTreeMap::new();
    let mut http: Option<Uploaded> = None;
    for e in item {
        let Ok(chunks) = fmp12::chunk::parse(&e.item) else {
            continue;
        };
        for c in chunks {
            let up = e.path.as_slice() == [vec![32]];
            match (e.path.as_slice(), c) {
                (_, Chunk::Kv { key: 130, data }) if up => {
                    http.get_or_insert_default().folder = fmp12::text(data);
                }
                (_, Chunk::Data(d)) if up => {
                    if let Ok(tag) = <[u8; 4]>::try_from(d) {
                        http.get_or_insert_default().tags.push(tag);
                    }
                }
                (_, _) if up => {}
                ([], Chunk::KvLong { key, data }) => {
                    if let Ok(tag) = <[u8; 4]>::try_from(key) {
                        out.insert(tag, data.to_vec());
                    }
                }
                ([tag], Chunk::Kv { key, data }) if key >= 1 => {
                    if let Ok(tag) = <[u8; 4]>::try_from(tag.as_slice()) {
                        out.entry(tag).or_default().extend_from_slice(data);
                    }
                }
                _ => {}
            }
        }
    }
    (out, http)
}

/// Container data uploaded over HTTPS before `UPLOAD_BINARY`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Uploaded {
    /// Streams whose data is the uploaded file.
    pub tags: Vec<[u8; 4]>,
    /// `MainDB/UploadTemp_FMS/<session key>/RC_Data_FMS/<file>/`.
    pub folder: String,
}

/// Raw key of a value item: a short key as its path integer, a long key
/// as its octets.
fn item_key(item: &[u8]) -> Option<ValueKey> {
    match fmp12::chunk::parse(item).ok()?.first()? {
        Chunk::Kv { key, .. } => Some(ValueKey::Short(*key)),
        Chunk::KvLong { key, .. } => Some(ValueKey::Long(key.to_vec())),
        // An empty value names its key: `00 02` key 2, `18 04 FNAM`.
        Chunk::Data(d) if d.len() > 3 => Some(ValueKey::Long(d.to_vec())),
        Chunk::Data(d) => fmp12::path_int(d).map(ValueKey::Short),
        _ => None,
    }
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ValueKey {
    Short(u32),
    Long(Vec<u8>),
}

/// The values of the node `base` whose keys the list names (a stream of
/// empty values: `00 02` = key 2, `18 04 FNAM` = key `FNAM`), as a stream
/// relative to `base`: `DOWNLOAD_LIST` with kind 1 (containers.md §3).
pub fn select(entries: &[Entry], base: &Key, list: &[Entry], view: &View) -> Vec<u8> {
    let wanted: Vec<ValueKey> = list.iter().filter_map(|e| item_key(&e.item)).collect();
    let es: Vec<&Entry> = entries
        .iter()
        .filter(|e| e.path == *base)
        .filter(|e| e.item == [0x80] || item_key(&e.item).is_some_and(|k| wanted.contains(&k)))
        .filter(|e| view.shows_entry(e))
        .collect();
    crate::store::stream(es.into_iter(), base.len())
}

impl Store {
    fn table_field(&self, table: u32, field: u32) -> Option<fmp12::schema::Field> {
        let tables = fmp12::schema::tables(&self.file).ok()?;
        tables
            .into_iter()
            .find(|t| t.id == table)?
            .fields
            .remove(&field)
    }

    /// The folder of external data: the hosting folder and the file's
    /// base directory (`fmstore::containers::base_folder`), `<file name>/`
    /// by default.
    // ponytail: every field uses the first base directory; fields with
    // another one (File › Manage › Containers) to do.
    pub fn base_dir(&self) -> PathBuf {
        let stem = self
            .path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let rel = fmstore::containers::base_folder(self.file.bytes())
            .ok()
            .filter(|p| !p.is_empty())
            .unwrap_or(format!("{stem}/"));
        let host = hosting_dir(&self.path);
        safe_join(&host, &rel).unwrap_or(host)
    }

    /// `UPLOAD_BINARY`: stores a container of field `field` of table
    /// `table` and returns its id in the table's store, and whether the
    /// store already held the same content (its use count then goes up).
    /// `folder` is the open-storage folder the client computed, `conn` its
    /// connection id: data sent over HTTPS is taken from its uploads only.
    pub fn upload_binary(
        &mut self,
        table: &[u8],
        field: u32,
        folder: &str,
        item: &[Entry],
        conn: Option<u32>,
    ) -> Result<(u32, bool)> {
        let t = fmp12::path_int(table).ok_or("bad table key")?;
        let (mut streams, http) = streams(item);
        if let Some(up) = http {
            // Each uploaded stream is the file named by its tag (`FILE`,
            // as `X-FMS-Rename` asked) in the folder the client uploaded
            // to (http.rs, containers.md §6).
            let rel = up
                .folder
                .strip_prefix("MainDB/")
                .filter(|r| {
                    r.strip_prefix(crate::http::UPLOAD_DIR)
                        .and_then(|r| r.strip_prefix('/')?.split('/').next()?.parse::<u64>().ok())
                        .is_some_and(|key| Some((key >> 32) as u32) == conn)
                })
                .ok_or("upload outside the upload folder")?;
            let dir = self.path.parent().unwrap_or(Path::new("."));
            for tag in up.tags {
                let name = String::from_utf8_lossy(&tag).into_owned();
                let path = safe_join(dir, &format!("{rel}{name}")).ok_or("bad upload path")?;
                let data = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                streams.insert(tag, data);
                let _ = std::fs::remove_file(&path);
            }
        }
        let data_tag = streams
            .keys()
            .find(|k| !META.contains(k))
            .copied()
            .ok_or("no data stream")?;
        let storage = self
            .table_field(t, field)
            .and_then(|f| f.external_storage());
        let mut s = Stored {
            streams: streams.clone(),
            ..Stored::default()
        };
        let mut file = None;
        if let Some(storage) = storage {
            let data = streams.remove(&data_tag).unwrap_or_default();
            let name = Some(name_of(&s)).filter(|n| !n.is_empty());
            let name = name.unwrap_or_else(|| "file".into());
            let dir = match storage {
                Storage::Open => folder.to_string(),
                Storage::Secure { .. } => String::new(),
            };
            // A different file of the same name in the folder: FileMaker
            // Server stores it as `<name>_1.<ext>` (containers.md §2).
            let file_name = match storage {
                Storage::Open => free_name(&self.base_dir(), &dir, &name),
                Storage::Secure { .. } => name.clone(),
            };
            let open = Stored::new_open(&name, &file_name, &dir, data);
            let reference = open
                .tag()
                .and_then(|k| open.streams.get(&k))
                .cloned()
                .unwrap_or_default();
            s.streams = streams;
            s.streams.insert(*b"REMO", open.streams[b"REMO"].clone());
            s.streams.insert(data_tag.map(|c| c ^ 0x20), reference);
            s.external_data = open.external_data;
            if let Storage::Secure { fewer_folders } = storage {
                s = s
                    .into_secure(t, fewer_folders, false)
                    .ok_or("no random source for the secure storage key")?;
                let path = s.secure_path().ok_or("no secure path")?;
                file = Some((path, s.encrypt_secure().ok_or("encryption failed")?));
            } else {
                let rel = format!("{dir}{file_name}");
                file = Some((rel, s.external_data.clone().unwrap_or_default()));
            }
        }
        let hash = s.hash();
        let tp = path_elem(t);
        let at = |rest: &[Vec<u8>]| {
            let mut p = vec![tp.clone(), vec![31]];
            p.extend(rest.iter().cloned());
            p
        };
        let index = at(&[vec![1], vec![8], hash.to_vec()]);
        let mut entries = self.entries.clone();
        // The same content again: one more use (containers.md §2).
        if let Some(id) = entries.iter().filter(|e| e.path == index).find_map(|e| {
            match fmp12::chunk::parse(&e.item).ok()?.first()? {
                Chunk::Data(d) if e.item.first() != Some(&0x80) => fmp12::path_int(d),
                _ => None,
            }
        }) {
            let node = at(&[vec![5], path_elem(id)]);
            let uses = uses(&entries, &node) + 1;
            set_kv(&mut entries, &node, 18, uses.to_be_bytes().to_vec());
            self.rewrite(entries, &[])?;
            return Ok((id, true));
        }
        if let Some((rel, bytes)) = &file {
            let path = safe_join(&self.base_dir(), rel).ok_or("bad external folder")?;
            if let Some(d) = path.parent() {
                std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
            }
            std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        let header = at(&[vec![1]]);
        let last = kv_len_int(&entries, &header, 0);
        let top = entries
            .iter()
            .filter(|e| e.path.len() == 4 && e.path[..3] == at(&[vec![5]])[..])
            .filter_map(|e| fmp12::path_int(&e.path[3]))
            .max()
            .unwrap_or(0);
        let id = (last as u32).max(top) + 1;
        let node = at(&[vec![5], path_elem(id)]);
        for p in [
            at(&[]),
            header.clone(),
            at(&[vec![1], vec![6]]),
            at(&[vec![1], vec![7]]),
            at(&[vec![1], vec![8]]),
            at(&[vec![5]]),
        ] {
            if !entries.iter().any(|e| e.path == p && e.item == [0x80]) {
                entries.push(mark(&p));
            }
        }
        set_kv(&mut entries, &header, 0, len_int(u64::from(id)));
        let count = count(&entries, &at(&[vec![1], vec![7]])) + 1;
        set_kv(&mut entries, &header, 4, count.to_be_bytes().to_vec());
        let changes = kv_len_int(&entries, &header, 252) + 1;
        set_kv(&mut entries, &header, 252, len_int(changes));
        entries.push(Entry {
            path: at(&[vec![1], vec![7]]),
            item: fmp12::write::encode(&Item::Data(path_elem(id))),
        });
        entries.push(mark(&index));
        entries.push(Entry {
            path: index,
            item: fmp12::write::encode(&Item::Data(path_elem(id))),
        });
        entries.extend(item_entries(&node, &s, &hash));
        self.rewrite(entries, &[])?;
        Ok((id, false))
    }

    /// `ADJUST_REFCOUNT`: adds `delta` to the use count (key 18) of the
    /// stored container `item` (`[T].[31].[5].[id]`); at 0 the container
    /// leaves the store. Returns the new count.
    pub fn adjust_refcount(&mut self, item: &Key, delta: i32) -> Result<u32> {
        let [table, store, five, id] = item.as_slice() else {
            return Err("not a stored container".into());
        };
        if store.as_slice() != [31] || five.as_slice() != [5] {
            return Err("not a stored container".into());
        }
        let mut entries = self.entries.clone();
        if !entries.iter().any(|e| e.path == *item) {
            return Err("no such container".into());
        }
        let n = (i64::from(uses(&entries, item)) + i64::from(delta)).max(0) as u32;
        if n > 0 {
            set_kv(&mut entries, item, 18, n.to_be_bytes().to_vec());
        } else {
            // Unused: its file outside the database goes too, as on
            // FileMaker Server (containers.md §5).
            self.remove_external(item);
            let hash = stored_hash(&entries, item);
            entries.retain(|e| !e.path.starts_with(item));
            let at = |rest: &[u8]| vec![table.clone(), vec![31], vec![1], vec![rest[0]]];
            let empty = fmp12::write::encode(&Item::Data(id.clone()));
            entries.retain(|e| !(e.path == at(&[7]) && e.item == empty));
            if let Some(h) = hash {
                let mut p = at(&[8]);
                p.push(h);
                entries.retain(|e| e.path != p);
            }
            let header = vec![table.clone(), vec![31], vec![1]];
            let count = count(&entries, &at(&[7]));
            set_kv(&mut entries, &header, 4, count.to_be_bytes().to_vec());
        }
        self.rewrite(entries, &[])?;
        Ok(n)
    }

    /// The file kept outside the database for the stored container `item`,
    /// if any, and whether it is in secure storage. Paths stay under the
    /// base directory (`safe_join`).
    fn external_file(&self, item: &Key) -> Option<(PathBuf, bool)> {
        let es: Vec<Entry> = self
            .entries
            .iter()
            .filter(|e| e.path.starts_with(item))
            .map(|e| Entry {
                path: e.path[item.len()..].to_vec(),
                item: e.item.clone(),
            })
            .collect();
        // Key 4 names a secure file's folders.
        let uid = es
            .iter()
            .filter(|e| e.path.is_empty())
            .filter_map(|e| fmp12::chunk::parse(&e.item).ok())
            .flatten()
            .find_map(|c| match c {
                Chunk::Kv { key: 4, data } => <[u8; 16]>::try_from(data).ok(),
                _ => None,
            });
        let s = Stored {
            streams: streams(&es).0,
            uid,
            ..Stored::default()
        };
        let x = s.external()?;
        let base = self.base_dir();
        let secure = x.storage != Storage::Open;
        let path = if secure {
            s.secure_path().and_then(|r| safe_join(&base, &r))
        } else {
            x.path().and_then(|r| safe_join(&base, &r))
        };
        Some((path?, secure))
    }

    /// Whether `folder` and `name` are those of the file kept outside the
    /// database for the stored container `item`.
    pub fn is_external_of(&self, item: &Key, folder: &str, name: &str) -> bool {
        let asked = safe_join(&self.base_dir(), &format!("{folder}{name}"));
        asked.is_some() && asked == self.external_file(item).map(|(p, _)| p)
    }

    /// Deletes the file kept outside the database for the stored
    /// container `item`, if any, and the secure-storage folders it leaves
    /// empty.
    fn remove_external(&self, item: &Key) {
        let Some((path, secure)) = self.external_file(item) else {
            return;
        };
        let base = self.base_dir();
        match std::fs::remove_file(&path) {
            Ok(()) => eprintln!("  unused external file {} removed", path.display()),
            Err(e) => eprintln!("  unused external file {}: {e}", path.display()),
        }
        if secure {
            let mut d = path.parent();
            while let Some(p) = d.filter(|p| p.starts_with(&base) && *p != base.as_path()) {
                if std::fs::remove_dir(p).is_err() {
                    break;
                }
                d = p.parent();
            }
        }
    }

    /// `VERIFY_CONTAINER`: 0 for a container kept outside the file, 5 for
    /// one stored inside (as FileMaker Server answered).
    pub fn container_kind(&self, table: &[u8], id: &[u8]) -> u16 {
        let node = vec![table.to_vec(), vec![31], vec![5], id.to_vec()];
        let remo = self.entries.iter().any(|e| {
            e.path == node
                && matches!(fmp12::chunk::parse(&e.item).ok().as_deref(),
                    Some([Chunk::KvLong { key, .. }]) if *key == b"REMO")
        });
        if remo { 0 } else { 5 }
    }

    /// `DOWNLOAD_FILE`: up to `max` octets from `offset` of an external
    /// file, `folder` relative to the base directory.
    pub fn read_external(
        &self,
        folder: &str,
        name: &str,
        offset: u64,
        max: usize,
    ) -> Result<Vec<u8>> {
        let rel = format!("{folder}{name}");
        let path = safe_join(&self.base_dir(), &rel).ok_or("bad external path")?;
        let b = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(b.len());
        Ok(b[start..(start + max).min(b.len())].to_vec())
    }
}

/// Streams FileMaker keeps next to the data (as in BaseCraft's reader).
const META: [&[u8; 4]; 6] = [b"FNAM", b"SIZE", b"DPI_", b"REMO", b"ENCR", b"FORK"];

fn name_of(s: &Stored) -> String {
    // FNAM: u32 1, kind (length octet + text), u16 length + name.
    let Some(b) = s.streams.get(b"FNAM") else {
        return String::new();
    };
    let k = b.get(4).copied().map_or(0, usize::from);
    let at = 5 + k;
    let n = b
        .get(at..at + 2)
        .map_or(0, |x| usize::from(u16::from_be_bytes([x[0], x[1]])));
    b.get(at + 2..at + 2 + n)
        .map(fmp12::text)
        .unwrap_or_default()
}

/// `name`, or `<stem>_1.<ext>`, `_2`… when the folder `dir` of `base`
/// already holds a file of that name.
fn free_name(base: &Path, dir: &str, name: &str) -> String {
    let taken = |n: &str| safe_join(base, &format!("{dir}{n}")).is_some_and(|p| p.exists());
    if !taken(name) {
        return name.to_string();
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    (1..)
        .map(|i| format!("{stem}_{i}{ext}"))
        .find(|n| !taken(n))
        .unwrap_or_default()
}

fn uses(entries: &[Entry], node: &[Vec<u8>]) -> u32 {
    entries
        .iter()
        .filter(|e| e.path == node)
        .find_map(|e| match fmp12::chunk::parse(&e.item).ok()?.first()? {
            Chunk::Kv { key: 18, data } => Some(u32::from_be_bytes((*data).try_into().ok()?)),
            _ => None,
        })
        .unwrap_or(0)
}

fn stored_hash(entries: &[Entry], node: &[Vec<u8>]) -> Option<Vec<u8>> {
    entries.iter().filter(|e| e.path == node).find_map(|e| {
        match fmp12::chunk::parse(&e.item).ok()?.first()? {
            Chunk::Kv { key: 4, data } => Some(data.to_vec()),
            _ => None,
        }
    })
}

/// Ids listed in a store's id set `[T].[31].[1].[7]`.
fn count(entries: &[Entry], set: &[Vec<u8>]) -> u32 {
    entries
        .iter()
        .filter(|e| e.path == set && e.item != [0x80])
        .count() as u32
}

/// The node of a stored container: marker, directory (key 2), MD5 of the
/// streams (key 4), use count 1 (key 18), an id (key 216) and the
/// streams, inline or sliced.
fn item_entries(node: &[Vec<u8>], s: &Stored, hash: &[u8; 16]) -> Vec<Entry> {
    let at = |path: Vec<Vec<u8>>, item: Vec<u8>| Entry { path, item };
    let mut uuid = crate::random_u64().to_be_bytes().to_vec();
    uuid.extend(crate::random_u64().to_be_bytes());
    let mut out = vec![
        at(node.to_vec(), vec![0x80]),
        at(node.to_vec(), kv_raw(&[2], &s.directory())),
        at(node.to_vec(), kv_raw(&[4], hash)),
        at(node.to_vec(), kv_raw(&[18], &1u32.to_be_bytes())),
        at(node.to_vec(), kv_raw(&[216], &uuid)),
    ];
    for (tag, d) in &s.streams {
        if d.len() <= INLINE_MAX {
            out.push(at(
                node.to_vec(),
                fmp12::write::encode(&Item::KvLong {
                    key: tag.to_vec(),
                    data: d.clone(),
                }),
            ));
            continue;
        }
        let mut sp = node.to_vec();
        sp.push(tag.to_vec());
        out.push(at(sp.clone(), vec![0x80]));
        out.push(at(
            sp.clone(),
            kv_raw(&[0], &(d.len() as u32).to_be_bytes()),
        ));
        for (i, c) in d.chunks(INLINE_MAX).enumerate() {
            out.push(at(sp.clone(), kv_raw(&path_elem(i as u32 + 1), c)));
        }
    }
    out
}
