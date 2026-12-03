//! `QUERY` (`0x56`) programs (docs/protocol/find.md): steps that find,
//! project and join record-id sets over the hosted file's indexes. The
//! client compiles a find into index keys and patterns; the host only
//! looks them up.

use std::collections::{BTreeMap, BTreeSet};

use fmp12::Chunk;
use fmp12::write::Entry;
use fmstore::index::{Lang, Sub};

use crate::stack::Key;
use crate::store::{self, Store};

pub type Ids = BTreeSet<u32>;

/// A field's index: (sub-index, key) → record ids. Sub-index 0 holds
/// whole values, 1 words (find.md §3).
pub type Index = BTreeMap<(u8, Vec<u8>), Ids>;

/// Program opcodes (find.md §2).
const FIND: u8 = 0x0A;
const PROJECT: u8 = 0x0B;
const JOIN: u8 = 0x0C;
/// Structure steps (schema.md §5).
const INSERT: u8 = 0x28;
const EXISTS: u8 = 0x29;
const VALUE: u8 = 0x2A;
const ALLOCATE: u8 = 0x2B;

/// The key of the records whose value is empty.
const EMPTY: [u8; 1] = [0x01];

/// Runs `program` (its entries, as the client sent them) and returns the
/// reply stream: node `[3]`, where the steps write their results.
pub fn run(st: &mut Store, program: &[Entry]) -> Vec<u8> {
    let mut out: BTreeMap<Key, (Vec<u8>, Ids)> = BTreeMap::new();
    // Results of structure steps: key 0 of a node of `[3]`.
    let mut vals: Vec<Entry> = Vec::new();
    for (n, step) in steps(program) {
        let path = |k: u32| step.get(&k).map(|v| store::components(v));
        if let Some(op @ (INSERT | EXISTS | VALUE | ALLOCATE)) =
            step.get(&0).and_then(|v| v.first().copied())
        {
            structure(st, program, op, &step, &mut vals);
            continue;
        }
        let table = step
            .get(&5)
            .and_then(|v| store::components(v).into_iter().next())
            .unwrap_or_default();
        let (Some(op), Some(src), Some(dest)) = (
            step.get(&0).and_then(|v| v.first().copied()),
            path(1),
            path(2),
        ) else {
            eprintln!("  query step {n}: no opcode, source or destination");
            continue;
        };
        let ids = match op {
            FIND => {
                let master = match path(13) {
                    Some(p) => out
                        .get(&p)
                        .map(|(_, ids)| ids.clone())
                        .unwrap_or_else(|| ids_at(program, &p)),
                    None => st.all_records(&table),
                };
                find(st, program, &src, master)
            }
            PROJECT => out
                .get(&src)
                .map(|(_, ids)| ids.clone())
                .unwrap_or_default(),
            JOIN => {
                let pred = path(3)
                    .and_then(|p| kv(program, &p).remove(&1))
                    .map(|v| predicate(&v))
                    .unwrap_or_default();
                join(st, program, &out, &src, &table, &pred)
            }
            _ => {
                eprintln!("  query step {n}: opcode {op:#04x} not supported");
                continue;
            }
        };
        out.insert(dest, (table, ids));
    }
    let mut es = vec![Entry {
        path: vec![vec![3]],
        item: vec![0x80],
    }];
    es.extend(vals);
    for (p, (_, ids)) in out.iter().filter(|(p, _)| p.len() > 1 && p[0] == [3]) {
        es.push(Entry {
            path: p.clone(),
            item: vec![0x80],
        });
        if let Some(item) = fmp12::save::id_set(ids) {
            es.push(Entry {
                path: p.clone(),
                item,
            });
        }
    }
    fmp12::write::sort(&mut es);
    store::stream(es.iter(), 1)
}

/// A structure step (schema.md §5): `0x2A` reads a value (key 1: the
/// node's path, then the value key), `0x29` tells whether a node exists
/// (key 1), `0x2B` allocates a catalogue id (key 10: the catalogue C, a
/// length-prefixed integer; `[C].[1]` key 0 is the last id used; keys 13
/// and 14: where the new id and the catalogue's modification count + 1
/// go), `0x28` copies the program's node at key 1 into the file at key 2.
/// A result is key 0 of its destination node.
fn structure(
    st: &mut Store,
    program: &[Entry],
    op: u8,
    step: &BTreeMap<u32, Vec<u8>>,
    vals: &mut Vec<Entry>,
) {
    let path = |k: u32| step.get(&k).map(|v| store::components(v));
    let mut put = |dest: Option<Key>, data: Vec<u8>| {
        let Some(dest) = dest else { return };
        vals.push(Entry {
            path: dest.clone(),
            item: vec![0x80],
        });
        if !data.is_empty() {
            vals.push(Entry {
                path: dest,
                item: fmp12::write::encode(&fmp12::write::Item::Kv { key: 0, data }),
            });
        }
    };
    let int = fmp12::save::len_int;
    match op {
        VALUE => {
            let v = path(1).and_then(|p| {
                let (last, node) = p.split_last()?;
                st.value(node, fmp12::path_int(last)?)
            });
            put(path(2), v.unwrap_or_default());
        }
        EXISTS => {
            let found = path(1).is_some_and(|p| st.entries.iter().any(|e| e.path.starts_with(&p)));
            put(path(2), int(u64::from(found)));
        }
        ALLOCATE => {
            let Some(c) = step.get(&10).and_then(|v| fmp12::save::read_len_int(v)) else {
                return;
            };
            let catalogue = vec![fmp12::save::path_elem(c as u32), vec![1]];
            let id = st.next_id(&catalogue);
            let count = st.len_int(&catalogue, 252) + 1;
            eprintln!("  query: new id {id} in catalogue {c}");
            put(path(13), int(id.into()));
            put(path(14), int(count));
        }
        _ => {
            let (Some(src), Some(dest)) = (path(1), path(2)) else {
                return;
            };
            let content: Vec<Entry> = program
                .iter()
                .filter(|e| e.path.len() > src.len() && e.path.starts_with(&src))
                .map(|e| Entry {
                    path: [&dest[..], &e.path[src.len()..]].concat(),
                    item: e.item.clone(),
                })
                .collect();
            if let Err(e) = st.insert(&dest, content) {
                eprintln!("  query insert into {}: {e}", crate::stack::show(&dest));
            }
        }
    }
}

/// The steps `[1].[n]` in order, each as key → value.
fn steps(program: &[Entry]) -> BTreeMap<u32, BTreeMap<u32, Vec<u8>>> {
    let mut out = BTreeMap::new();
    for e in program
        .iter()
        .filter(|e| e.path.len() == 2 && e.path[0] == [1])
    {
        if let Some(n) = fmp12::path_int(&e.path[1]) {
            out.entry(n)
                .or_insert_with(BTreeMap::new)
                .extend(kv(std::slice::from_ref(e), &e.path));
        }
    }
    out
}

/// Values of the node at `path`, by key.
fn kv(program: &[Entry], path: &[Vec<u8>]) -> BTreeMap<u32, Vec<u8>> {
    program
        .iter()
        .filter(|e| e.path == path)
        .filter_map(|e| match fmp12::chunk::parse(&e.item).ok()?.first() {
            Some(Chunk::Kv { key, data }) => Some((*key, data.to_vec())),
            _ => None,
        })
        .collect()
}

/// The record-id set the client wrote at `path`.
fn ids_at(program: &[Entry], path: &[Vec<u8>]) -> Ids {
    program
        .iter()
        .filter(|e| e.path == path)
        .filter_map(|e| fmp12::chunk::parse(&e.item).ok())
        .flatten()
        .flat_map(|c| fmp12::save::read_id_set(&c))
        .collect()
}

/// `0x0A`: the records of `master` that every finder of the request at
/// `src` matches.
fn find(st: &mut Store, program: &[Entry], src: &[Vec<u8>], mut master: Ids) -> Ids {
    for (k, blob) in kv(program, src) {
        let Some(f) = Finder::parse(&blob) else {
            eprintln!("  finder {k}: not understood {blob:02x?}");
            return Ids::new();
        };
        let hit = f.eval(st);
        master.retain(|r| hit.contains(r));
    }
    master
}

/// One pair of a join predicate: comparison, target field, source field.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pair {
    op: u8,
    target: u32,
    source: u32,
}

fn predicate(b: &[u8]) -> Vec<Pair> {
    let mut r = Reader(b);
    let mut out = Vec::new();
    while let (Some(op), Some(t), Some(s)) = (r.u8(), r.key(), r.key()) {
        let id = |k: Vec<u8>| fmp12::path_int(&k).unwrap_or(0);
        out.push(Pair {
            op,
            target: id(t),
            source: id(s),
        });
    }
    out
}

/// `0x0C`: the records of `table` related to the source. The source is a
/// set computed by an earlier step (its records' values are matched), or
/// index keys the client sent as `[src].[group].[source field]`.
fn join(
    st: &mut Store,
    program: &[Entry],
    out: &BTreeMap<Key, (Vec<u8>, Ids)>,
    src: &[Vec<u8>],
    table: &[u8],
    pred: &[Pair],
) -> Ids {
    // ponytail: equality joins only; `<`, `>`, `≠` and `×` predicates
    // find nothing.
    if pred.is_empty() || pred.iter().any(|p| p.op != 0) {
        eprintln!("  join predicate {pred:?} not supported");
        return Ids::new();
    }
    // Per group, per source field: the keys to look up.
    let mut groups: BTreeMap<Vec<u8>, BTreeMap<u32, BTreeSet<Vec<u8>>>> = BTreeMap::new();
    if let Some((from, ids)) = out.get(src) {
        let mut g = BTreeMap::new();
        for p in pred {
            let keys = st
                .index(from, p.source)
                .iter()
                .filter(|((sub, k), r)| *sub == 0 && k[..] != EMPTY && !r.is_disjoint(ids))
                .map(|((_, k), _)| k.clone())
                .collect();
            g.insert(p.source, keys);
        }
        groups.insert(Vec::new(), g);
    } else {
        for e in program.iter().filter(|e| e.path.len() == src.len() + 2) {
            if !e.path.starts_with(src) {
                continue;
            }
            let Some(field) = fmp12::path_int(&e.path[src.len() + 1]) else {
                continue;
            };
            for c in fmp12::chunk::parse(&e.item).unwrap_or_default() {
                if let Chunk::Data(k) = c {
                    groups
                        .entry(e.path[src.len()].clone())
                        .or_default()
                        .entry(field)
                        .or_default()
                        .insert(k.to_vec());
                }
            }
        }
    }
    let mut found = Ids::new();
    for g in groups.values() {
        let mut hit: Option<Ids> = None;
        for p in pred {
            let idx = st.index(table, p.target);
            let ids: Ids = g
                .get(&p.source)
                .into_iter()
                .flatten()
                .filter_map(|k| idx.get(&(0, k.clone())))
                .flatten()
                .copied()
                .collect();
            hit = Some(match hit {
                Some(h) => h.intersection(&ids).copied().collect(),
                None => ids,
            });
        }
        found.extend(hit.unwrap_or_default());
    }
    found
}

/// A find criterion as the client compiled it (find.md §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finder {
    pub kind: u8,
    /// 0 words, 1 whole value, 2 whole repetition.
    pub scope: u8,
    /// Bit 0: the low key is included; bit 1: the high key is included.
    pub flags: u8,
    pub table: Vec<u8>,
    pub field: u32,
    pub low: Vec<u8>,
    pub high: Vec<u8>,
    pub pattern: Vec<Atom>,
}

/// One element of a match pattern (find.md §4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Atom {
    Text(String),
    /// `@`: one character.
    One,
    /// `#`: one digit.
    Digit,
    /// `*`: any characters.
    Any,
    /// Zero or one character.
    Optional,
}

impl Finder {
    pub fn parse(b: &[u8]) -> Option<Finder> {
        let mut r = Reader(b);
        let (kind, scope, flags) = (r.u8()?, r.u8()?, r.u8()?);
        let table = r.key()?;
        let field = fmp12::path_int(&r.key()?)?;
        r.take(2)?; // repetition
        let mut f = Finder {
            kind,
            scope,
            flags,
            table,
            field,
            low: Vec::new(),
            high: Vec::new(),
            pattern: Vec::new(),
        };
        match kind {
            8 => {
                let n = u16::from_be_bytes(r.take(2)?.try_into().ok()?);
                let types = r.take(usize::from(n))?.to_vec();
                for t in types {
                    f.pattern.push(match t {
                        0 => {
                            r.u8()?; // 1 for a quoted text
                            let s = fmp12::text(r.text()?);
                            r.u8()?; // style
                            Atom::Text(s)
                        }
                        1 => Atom::One,
                        2 => Atom::Digit,
                        3 | 5 => Atom::Any,
                        4 => Atom::Optional,
                        _ => return None,
                    });
                }
            }
            // Date and time patterns (to verify).
            9 => return None,
            _ => {
                f.low = r.key()?;
                f.high = r.key()?;
            }
        }
        Some(f)
    }

    /// The records of the finder's table that it matches.
    fn eval(&self, st: &mut Store) -> Ids {
        let sub = u8::from(self.scope == 0);
        match self.kind {
            // Key match, and its complement.
            0 | 1 => {
                let hit = st
                    .index(&self.table, self.field)
                    .get(&(sub, self.low.clone()))
                    .cloned()
                    .unwrap_or_default();
                if self.kind == 0 {
                    return hit;
                }
                let mut all = st.all_records(&self.table);
                all.retain(|r| !hit.contains(r));
                all
            }
            // Key range.
            2 => {
                let (lo_in, hi_in) = (self.flags & 1 != 0, self.flags & 2 != 0);
                let ok = |k: &[u8]| {
                    let lo = if lo_in {
                        k >= &self.low[..]
                    } else {
                        k > &self.low[..]
                    };
                    let hi = if hi_in {
                        k <= &self.high[..]
                    } else {
                        k < &self.high[..]
                    };
                    lo && hi
                };
                union(st.index(&self.table, self.field), sub, |k| ok(k))
            }
            // Keys holding a run of weights (`*sin*`); a pattern finder
            // follows to check the values.
            3 => {
                let n = self.low.len();
                let has = |k: &[u8]| {
                    n > 0
                        && k.len() > n
                        && (1..=k.len() - n)
                            .step_by(2)
                            .any(|i| k[i..i + n] == self.low[..])
                };
                union(st.index(&self.table, self.field), sub, has)
            }
            // Duplicates: keys shared by two records or more (10: all but
            // the first record of each, to verify).
            7 | 10 => {
                let mut out = Ids::new();
                for ((s, k), ids) in st.index(&self.table, self.field) {
                    if *s == sub && k[..] != EMPTY && ids.len() > 1 {
                        out.extend(ids.iter().skip(usize::from(self.kind == 10)));
                    }
                }
                out
            }
            8 => {
                let Some((_, lang, values)) = st.values(&self.table, self.field) else {
                    return Ids::new();
                };
                let mut out = Ids::new();
                for (r, text) in values {
                    let mut parts = if self.scope == 0 {
                        fmstore::index::words(&text, lang)
                    } else {
                        vec![text.as_str()]
                    };
                    if parts.is_empty() {
                        parts.push("");
                    }
                    if parts
                        .iter()
                        .any(|p| matches(&self.pattern, &units(p, lang), lang))
                    {
                        out.insert(r);
                    }
                }
                out
            }
            k => {
                eprintln!("  finder kind {k} not supported");
                Ids::new()
            }
        }
    }
}

/// The records under the keys of sub-index `sub` that `ok` accepts.
fn union(idx: &Index, sub: u8, ok: impl Fn(&[u8]) -> bool) -> Ids {
    idx.iter()
        .filter(|((s, k), _)| *s == sub && ok(k))
        .flat_map(|(_, ids)| ids.iter().copied())
        .collect()
}

/// A text's characters with their collation weights; characters that
/// weigh nothing are left out, as the index leaves them out.
fn units(s: &str, lang: Lang) -> Vec<(char, Vec<u8>)> {
    s.chars()
        .filter_map(|c| {
            let k = fmstore::index::index_key(&c.to_string(), lang, Sub::Whole).ok()?;
            Some((c, k.into_iter().next()?.key.split_off(1)))
        })
        .collect()
}

/// Whether `pattern` matches all of `u`, case and accents compared as the
/// index compares them.
fn matches(pattern: &[Atom], u: &[(char, Vec<u8>)], lang: Lang) -> bool {
    let Some((first, rest)) = pattern.split_first() else {
        return u.is_empty();
    };
    match first {
        Atom::Text(t) => {
            let t = units(t, lang);
            u.len() >= t.len()
                && u.iter().zip(&t).all(|(a, b)| a.1 == b.1)
                && matches(rest, &u[t.len()..], lang)
        }
        Atom::One => !u.is_empty() && matches(rest, &u[1..], lang),
        Atom::Digit => {
            u.first().is_some_and(|c| c.0.is_ascii_digit()) && matches(rest, &u[1..], lang)
        }
        Atom::Any => (0..=u.len()).any(|i| matches(rest, &u[i..], lang)),
        Atom::Optional => matches(rest, u, lang) || (!u.is_empty() && matches(rest, &u[1..], lang)),
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = (self.0.get(..n)?, self.0.get(n..)?);
        self.0 = b;
        Some(a)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    /// A key: u8 octet count, then `len bytes` components; the first.
    fn key(&mut self) -> Option<Vec<u8>> {
        let n = self.u8()?;
        let b = self.take(usize::from(n))?;
        Some(store::components(b).into_iter().next().unwrap_or_default())
    }

    /// A text's octets: a length of 1, 2 (`80`–`BF`), 3 (`C2`) or 5 (`C4`)
    /// octets, then the octets.
    fn text(&mut self) -> Option<&'a [u8]> {
        let b = self.u8()?;
        let n = match b {
            0..0x80 => usize::from(b),
            0x80..0xC0 => usize::from(b & 0x3F) << 8 | usize::from(self.u8()?),
            0xC2 => usize::from(u16::from_be_bytes(self.take(2)?.try_into().ok()?)),
            0xC4 => u32::from_be_bytes(self.take(4)?.try_into().ok()?) as usize,
            _ => return None,
        };
        self.take(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::tests::hex;

    #[test]
    fn finders_parse() {
        // City starts with "hel" (word range).
        let f = Finder::parse(&hex(
            "02 00 01 03 02 80 01 02 01 08 00 01 08 07 01 12 d3 12 6b 13 30
             0a 09 01 12 d3 12 6b 13 30 ff fe",
        ));
        let f = f.unwrap_or_else(|| panic!());
        assert_eq!((f.kind, f.scope, f.flags, f.field), (2, 0, 1, 8));
        assert_eq!(f.table, [0x80, 1]);
        assert_eq!(f.low, hex("01 12 d3 12 6b 13 30"));
        assert_eq!(f.high, hex("01 12 d3 12 6b 13 30 ff fe"));
        // "Lond@es": text, one character, text.
        let m = Finder::parse(&hex(
            "08 00 00 03 02 80 01 02 01 08 00 01 00 03 00 01 00 00 04 16 35 34 3e 00 00 02 3f 29 00",
        ))
        .unwrap_or_else(|| panic!());
        assert_eq!(
            m.pattern,
            [
                Atom::Text("Lond".into()),
                Atom::One,
                Atom::Text("es".into())
            ]
        );
    }

    #[test]
    fn patterns_match() {
        let l = Lang::English;
        let p = [Atom::Any, Atom::Text("sin".into()), Atom::Any];
        assert!(matches(&p, &units("Helsinki", l), l));
        assert!(!matches(&p, &units("London", l), l));
        let p = [Atom::Text("item".into()), Atom::Digit];
        assert!(matches(&p, &units("Item3", l), l));
        assert!(!matches(&p, &units("Items", l), l));
        assert!(matches(
            &[
                Atom::Text("Lond".into()),
                Atom::One,
                Atom::Text("es".into())
            ],
            &units("Londres", l),
            l
        ));
    }

    #[test]
    fn predicates_parse() {
        assert_eq!(
            predicate(&hex("00 02 01 06 02 01 01")),
            [Pair {
                op: 0,
                target: 6,
                source: 1
            }]
        );
    }
}
