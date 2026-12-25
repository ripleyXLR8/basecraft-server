//! What a FileMaker Pro client of port 5003 does not get
//! (docs/admin/security.md §2.10): the values of the fields its account has
//! no access to, or of tables whose records it may not view, when nothing
//! in the file's structure shows that FileMaker Pro needs them.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use fmformula::{Form, Tok};
use fmp12::Chunk;
use fmp12::save::path_elem;
use fmp12::schema::{DataType, Field, FieldKind};
use fmp12::security::{Level, MODIFIABLE, NO_ACCESS, Session as Login};
use fmp12::write::Entry;

use crate::find;
use crate::perform::enters_itself;
use crate::stack::Key;
use crate::store::{self, Store, Values};

/// The fields the structure of a file reads: match and sort fields of
/// relationships, formulas of fields, custom functions and record limits,
/// lookups, summaries, value lists, and fields validated as unique or
/// existing. FileMaker Pro may need their values whatever the account's
/// rights (to verify), so they are never hidden.
#[derive(Default)]
pub struct Mentions {
    /// (base table, field) of this file.
    own: BTreeSet<(u32, u32)>,
    /// Fields of other files: the source's file names in lower case
    /// without `.fmp12` (`None`: a variable, any file), table, field.
    other: Vec<(Option<String>, u32, u32)>,
    /// Texts in formulas, in lower case: `Evaluate`, `GetField` and
    /// `ExecuteSQL` name fields in them.
    texts: Vec<String>,
    /// Something could not be read: every field may be needed.
    unread: bool,
}

fn stem(name: &str) -> String {
    let n = name.to_lowercase();
    n.strip_suffix(".fmp12").unwrap_or(&n).to_string()
}

impl Mentions {
    pub fn read(st: &Store) -> Mentions {
        let mut m = Mentions::default();
        if let Err(e) = m.fill(st) {
            eprintln!("  field rights not applied to downloads: {e}");
            m.unread = true;
        }
        m
    }

    fn fill(&mut self, st: &Store) -> store::Result<()> {
        let e = |e: &dyn std::fmt::Display| e.to_string();
        let sources = fmstore::occurrences::read_sources(st.file.bytes()).map_err(|x| e(&x))?;
        let tos: BTreeMap<u32, (u32, u32)> = fmp12::graph::table_occurrences(&st.file)
            .map_err(|x| e(&x))?
            .into_iter()
            .map(|t| (t.id, (t.source(), t.base_table)))
            .collect();
        let mut add = |to: u32, field: u32| match tos.get(&to) {
            Some((0, t)) => {
                self.own.insert((*t, field));
            }
            Some((s, t)) => {
                let paths = sources.get(s).map_or(&[][..], |s| &s.paths);
                if paths.is_empty() {
                    self.other.push((None, *t, field));
                }
                for p in paths {
                    let name = (!p.is_variable()).then(|| stem(&p.name));
                    self.other.push((name, *t, field));
                }
            }
            None => {}
        };
        for r in fmp12::graph::relationships(&st.file).map_err(|x| e(&x))? {
            for p in &r.predicates {
                add(r.left, p.left_field);
                add(r.right, p.right_field);
            }
            for k in r.left_sort.iter().chain(&r.right_sort) {
                add(k.to, k.field);
            }
        }
        for l in fmp12::valuelists::value_lists(&st.file).map_err(|x| e(&x))? {
            if let fmp12::valuelists::Source::Field {
                to, field, second, ..
            } = l.source
            {
                add(to, field);
                if let Some((to, field)) = second {
                    add(to, field);
                }
            }
        }
        let tables = fmp12::schema::tables(&st.file).map_err(|x| e(&x))?;
        for f in tables.iter().flat_map(|t| t.fields.values()) {
            if let Some(l) = f.lookup() {
                add(l.from, l.field);
            } else if f.auto_lookup() {
                return Err(format!("lookup of field {:?} not read", f.name));
            }
        }
        let limits = st.security.sets.iter().flat_map(|s| s.tables.values());
        let limits = limits
            .flat_map(|t| t.limits.iter().flatten())
            .map(|l| l.tokens.clone());
        for source in formulas(&st.entries).into_iter().chain(limits) {
            for t in fmformula::decode(&source, Form::Source).map_err(|x| e(&x))? {
                match t {
                    Tok::Field { r, .. } => {
                        // The occurrence as `fmp12` numbers it.
                        let to = fmstore::tables::key_number(r.occurrence)
                            .and_then(|k| fmp12::path_int(&k));
                        add(to.ok_or("occurrence not read")?, r.field);
                    }
                    Tok::Text(s) => self.texts.push(s.as_str().to_lowercase()),
                    _ => {}
                }
            }
        }
        for t in &tables {
            for (&id, f) in &t.fields {
                if let Some(s) = f.summary() {
                    let by = [Some(s.field), f.summary_by(), f.summary_second()];
                    self.own.extend(by.into_iter().flatten().map(|x| (t.id, x)));
                } else if f.kind() == FieldKind::Summary {
                    return Err(format!("summary {:?} not read", f.name));
                }
                let v = f.validation();
                if v.unique || v.existing {
                    self.own.insert((t.id, id));
                }
            }
        }
        Ok(())
    }

    /// The fields of the hosted file `name` that this file mentions.
    pub fn of_file(&self, name: &str) -> impl Iterator<Item = (u32, u32)> {
        let name = stem(name);
        self.other
            .iter()
            .filter(move |(n, ..)| n.as_ref().is_none_or(|n| *n == name))
            .map(|(_, t, f)| (*t, *f))
    }
}

/// The source form of every formula in field definitions
/// (`[T].[3].[5].[F].…`) and custom functions (`[16].[5].[id].…`): key 5 of
/// a node, or the slices of its sub-node `[5]` when long.
fn formulas(entries: &[Entry]) -> Vec<Vec<u8>> {
    let mut whole = Vec::new();
    let mut sliced: BTreeMap<&[Vec<u8>], BTreeMap<u32, Vec<u8>>> = BTreeMap::new();
    for e in entries {
        // The definition's own node, whose values are no formulas.
        let def = match &e.path[..] {
            [t, a, b, _, ..] if fmp12::path_int(t).is_some_and(|t| t >= 128) => {
                (*a == [3] && *b == [5]).then_some(4)
            }
            [c, a, _, ..] if *c == [16] && *a == [5] => Some(3),
            _ => None,
        };
        let Some(def) = def.filter(|d| e.path.len() > *d) else {
            continue;
        };
        let Some(Chunk::Kv { key, data }) = fmp12::chunk::parse(&e.item)
            .ok()
            .and_then(|c| c.first().copied())
        else {
            continue;
        };
        let last = e.path.len() - 1;
        if last > def && e.path[last] == [5] {
            if key >= 1 {
                let node = sliced.entry(&e.path[..last]).or_default();
                node.insert(key, data.to_vec());
            }
        } else if key == 5 {
            whole.push(data.to_vec());
        }
    }
    whole.extend(sliced.into_values().map(|s| {
        let parts: Vec<Vec<u8>> = s.into_values().collect();
        parts.concat()
    }));
    whole
}

/// What a client's account does not get. The default hides nothing.
#[derive(Default)]
pub struct View {
    /// Fields whose values, indexes and matches are hidden, by table key.
    fields: BTreeMap<Vec<u8>, BTreeSet<u32>>,
    /// Stored containers (their ids in `[T].[31].[5]`) used by hidden
    /// container fields only, by table key. The records keep the ids: the
    /// client counts their uses when it deletes a record.
    items: BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>>,
}

impl View {
    /// `external`: this file's fields that other hosted files mention. An
    /// account that may run a script with full access privileges gets
    /// everything: the script reads on the client.
    // ponytail: built again for each command, over all the fields of the
    // file; keep it with the login if large files show it.
    pub fn new(st: &mut Store, login: Option<&Login>, external: &BTreeSet<(u32, u32)>) -> View {
        let mut v = View::default();
        let Some(l) = login.filter(|l| !l.full_access()) else {
            return v;
        };
        let set = l.privileges();
        if st.elevated.iter().any(|&id| set.script(id) != NO_ACCESS) {
            return v;
        }
        let m: Arc<Mentions> = st.mentions();
        let Ok(tables) = fmp12::schema::tables(&st.file) else {
            return v;
        };
        if m.unread {
            return v;
        }
        for t in &tables {
            let none = set.table(t.id).view == Level::No;
            let hidden = |id: u32, f: &Field| {
                (none || set.field(t.id, id) == NO_ACCESS)
                    && !m.own.contains(&(t.id, id))
                    && !external.contains(&(t.id, id))
                    && {
                        let name = f.name.to_lowercase();
                        !m.texts.iter().any(|x| x.contains(&name))
                    }
            };
            let mut fields = BTreeSet::new();
            let mut containers = BTreeSet::new();
            for (&id, f) in t.fields.iter().filter(|(id, f)| hidden(**id, f)) {
                match f.kind() {
                    FieldKind::Normal if f.data_type() == DataType::Container => {
                        containers.insert(id);
                    }
                    // The client computes these again from its own copy of
                    // the record: without the value it could write another.
                    FieldKind::Normal if enters_itself(f, false) => {}
                    FieldKind::Calculated if f.stored() => {}
                    _ => {
                        fields.insert(id);
                    }
                }
            }
            let key = path_elem(t.id);
            if !containers.is_empty() {
                let ids = only_in(&st.entries, &key, &containers);
                v.items.insert(key.clone(), ids);
            }
            if !fields.is_empty() {
                v.fields.insert(key, fields);
            }
        }
        v
    }

    /// Tables (their keys) of which something is hidden.
    pub fn tables(&self) -> BTreeSet<&Vec<u8>> {
        self.fields.keys().chain(self.items.keys()).collect()
    }

    /// Whether the account does not get `field` of the table `table`.
    pub fn hides(&self, table: &[u8], field: u32) -> bool {
        self.fields.get(table).is_some_and(|f| f.contains(&field))
    }

    /// Whether the account does not get the stored container `id`.
    pub fn hides_item(&self, table: &[u8], id: &[u8]) -> bool {
        self.items.get(table).is_some_and(|i| i.contains(id))
    }

    /// Whether some stored container is hidden.
    pub fn hides_items(&self) -> bool {
        self.items.values().any(|i| !i.is_empty())
    }

    /// Whether the account gets the node or the value named by `key`.
    pub fn shows(&self, key: &[Vec<u8>]) -> bool {
        let (table, part, rest) = match key {
            [t, p, rest @ ..] if !self.fields.is_empty() || !self.items.is_empty() => (t, p, rest),
            _ => return true,
        };
        let field = |k: &[u8]| {
            fmstore::record::parse_field_key(k).is_some_and(|(f, _)| self.hides(table, f.into()))
        };
        match (part.as_slice(), rest) {
            // A record's values, global values, indexes.
            ([5], [_, f, ..]) | ([8] | [1], [f, ..]) => !field(f),
            ([31], [five, id, ..]) if *five == [5] => !self.hides_item(table, id),
            _ => true,
        }
    }

    /// [`View::shows`] of an entry of the file.
    pub fn shows_entry(&self, e: &Entry) -> bool {
        if self.fields.is_empty() && self.items.is_empty() {
            return true;
        }
        match store::key_value(&e.item) {
            Some((k, _)) => self.shows(&[&e.path[..], &[k]].concat()),
            None => self.shows(&e.path),
        }
    }
}

/// The stored containers that the records of `table` use in `fields` and in
/// no other field. A value is the id in hexadecimal, then U+E000
/// (containers.md §1).
fn only_in(entries: &[Entry], table: &[u8], fields: &BTreeSet<u32>) -> BTreeSet<Vec<u8>> {
    let (mut inside, mut others) = (BTreeSet::new(), BTreeSet::new());
    for e in entries {
        let [t, five, _, f] = &e.path[..] else {
            continue;
        };
        if t != table || *five != [5] {
            continue;
        }
        let Some((_, v)) = store::key_value(&e.item).filter(|(k, _)| *k == [1]) else {
            continue;
        };
        let text = fmp12::text(&v);
        let id = text.split_once('\u{E000}').map(|(id, _)| id);
        let Some(id) = id.and_then(|id| u32::from_str_radix(id, 16).ok()) else {
            continue;
        };
        let field = fmstore::record::parse_field_key(f).map(|(f, _)| u32::from(f));
        if field.is_some_and(|f| fields.contains(&f)) {
            inside.insert(path_elem(id));
        } else {
            others.insert(path_elem(id));
        }
    }
    inside.retain(|id| !others.contains(id));
    inside
}

/// The store as an account sees it, for `QUERY` programs: a hidden field
/// has no index and no value.
pub struct Seen<'a> {
    pub st: &'a mut Store,
    pub view: &'a View,
}

impl std::ops::Deref for Seen<'_> {
    type Target = Store;
    fn deref(&self) -> &Store {
        self.st
    }
}

impl std::ops::DerefMut for Seen<'_> {
    fn deref_mut(&mut self) -> &mut Store {
        self.st
    }
}

impl Seen<'_> {
    pub fn index(&mut self, table: &[u8], field: u32) -> &find::Index {
        static NONE: find::Index = find::Index::new();
        if self.view.hides(table, field) {
            return &NONE;
        }
        self.st.index(table, field)
    }

    pub fn values(&self, table: &[u8], field: u32) -> Option<Values> {
        let mut v = self.st.values(table, field)?;
        if self.view.hides(table, field) {
            v.2.clear();
        }
        Some(v)
    }

    pub fn value(&self, path: &[Vec<u8>], key: u32) -> Option<Vec<u8>> {
        let full = [path, &[path_elem(key)]].concat();
        self.view.shows(&full).then(|| self.st.value(path, key))?
    }

    /// Whether the file has the node `path`.
    pub fn exists(&self, path: &[Vec<u8>]) -> bool {
        let mut under = self.st.entries.iter().filter(|e| e.path.starts_with(path));
        under.any(|e| self.view.shows_entry(e))
    }
}

/// Before the commit of record `rec` of the file, puts back in `uploads`
/// the stored values that the client did not have. A client sends the whole
/// record and lists the fields it changed (commands.md §5): a value neither
/// sent nor in `changed` is one it never got, under this account or under
/// the one it was logged in with before. A field hidden from the account,
/// which has no right to change it, keeps its value whatever was sent; the
/// client is not told, as the answer would tell whether a guess was right.
pub fn keep_unsent(
    st: &Store,
    uploads: &mut Vec<Entry>,
    rec: &Key,
    changed: &BTreeSet<u32>,
    view: &View,
    login: Option<&Login>,
) {
    let Some(table) = fmp12::save::key_int(&rec[0]) else {
        return;
    };
    // A record not sent at all is the commit's to refuse.
    if !uploads.iter().any(|e| e.path.starts_with(rec)) {
        return;
    }
    let old = fmstore::tree::scan_under(st.file.bytes(), rec).unwrap_or_default();
    if old.is_empty() {
        return;
    }
    let field = |full: &[Vec<u8>]| {
        fmstore::record::parse_field_key(full.get(rec.len())?).map(|(f, _)| u32::from(f))
    };
    let of_entry = |e: &Entry| {
        if !e.path.starts_with(rec) {
            return None;
        }
        store::entry_item(e).and_then(|(k, _)| field(&k.full))
    };
    let sent: BTreeSet<u32> = uploads.iter().filter_map(of_entry).collect();
    let held: BTreeSet<u32> = old.iter().filter_map(|(k, _)| field(&k.full)).collect();
    let locked = |f: u32| {
        view.hides(&rec[0], f)
            && login.is_some_and(|l| l.privileges().field(table, f) != MODIFIABLE)
    };
    let mut keep: BTreeSet<u32> = held
        .iter()
        .copied()
        .filter(|f| !sent.contains(f) && !changed.contains(f))
        .collect();
    if !keep.is_empty() {
        // Only the kinds of fields that a view hides.
        let defs = fmp12::schema::tables(&st.file).unwrap_or_default();
        let defs = defs.into_iter().find(|t| t.id == table);
        keep.retain(|f| {
            defs.as_ref()
                .and_then(|t| t.fields.get(f))
                .is_some_and(|d| d.data_type() != DataType::Container && !enters_itself(d, false))
        });
    }
    keep.extend(held.iter().copied().filter(|f| locked(*f)));
    uploads.retain(|e| of_entry(e).is_none_or(|f| !locked(f)));
    for (k, v) in old {
        if !field(&k.full).is_some_and(|f| keep.contains(&f)) {
            continue;
        }
        uploads.push(if k.kind == fmstore::tree::ItemKind::Marker {
            store::mark(&k.full)
        } else {
            let (key, path) = (
                k.full[k.full.len() - 1].clone(),
                &k.full[..k.full.len() - 1],
            );
            Entry {
                path: path.to_vec(),
                item: fmp12::save::kv_raw(&key, &v),
            }
        });
    }
}
