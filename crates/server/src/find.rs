//! `QUERY` (`0x56`) programs (docs/protocol/find.md): steps that find,
//! project and join record-id sets over the hosted file's indexes. The
//! client compiles a find into index keys and patterns; the host only
//! looks them up.

use std::collections::{BTreeMap, BTreeSet};

use fmp12::Chunk;
use fmp12::write::Entry;
use fmstore::index::{Lang, Sub};

use crate::rights::Seen;
use crate::stack::Key;
use crate::store;

pub type Ids = BTreeSet<u32>;

/// A field's index: (sub-index, key) → record ids. Sub-index 0 holds
/// whole values, 1 words (find.md §3).
pub type Index = BTreeMap<(u8, Vec<u8>), Ids>;

/// Program opcodes (find.md §2).
const FIND: u8 = 0x0A;
const PROJECT: u8 = 0x0B;
const JOIN: u8 = 0x0C;
const SUM: u8 = 0x0F;
const SAME_VALUE: u8 = 0x12;
const VALUE_LIST: u8 = 0x13;
/// Structure steps (schema.md §5).
const INSERT: u8 = 0x28;
const EXISTS: u8 = 0x29;
const VALUE: u8 = 0x2A;
const ALLOCATE: u8 = 0x2B;

/// The key of the records whose value is empty.
const EMPTY: [u8; 1] = [0x01];

/// What `program`'s insert steps write: the file node, and the names of the
/// children they add or replace there.
pub fn changes(program: &[Entry]) -> Vec<(Key, BTreeSet<Vec<u8>>)> {
    steps(program)
        .into_values()
        .filter(|s| s.get(&0).and_then(|v| v.first()) == Some(&INSERT))
        .map(|s| {
            let path = |k: u32| s.get(&k).map(|v| store::components(v)).unwrap_or_default();
            let src = path(1);
            let children = program
                .iter()
                .filter(|e| e.path.starts_with(&src))
                .filter_map(|e| e.path.get(src.len()).cloned())
                .collect();
            (path(2), children)
        })
        .collect()
}

/// Runs `program` (its entries, as the client sent them) and returns the
/// reply stream: node `[3]`, where the steps write their results; `None`
/// when a step is not supported, for the command to be refused.
pub fn run(st: &mut Seen, program: &[Entry]) -> Option<Vec<u8>> {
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
        if step.get(&0).and_then(|v| v.first()) == Some(&SUM) {
            let at = [vec![1], fmp12::save::path_elem(n)];
            let (Some(dest), Some(text)) = (path(2), summary(st, program, &at, &step)) else {
                eprintln!("  query step {n}: summary not computed");
                return None;
            };
            let mut value = (text.len() as u32).to_be_bytes().to_vec();
            value.extend_from_slice(text.as_bytes());
            vals.push(Entry {
                path: dest.clone(),
                item: vec![0x80],
            });
            for (key, data) in [(0, value), (0x12, 21u32.to_be_bytes().to_vec())] {
                vals.push(Entry {
                    path: dest.clone(),
                    item: fmp12::write::encode(&fmp12::write::Item::Kv { key, data }),
                });
            }
            continue;
        }
        if step.get(&0).and_then(|v| v.first()) == Some(&VALUE_LIST) {
            let (Some(dest), Some(list)) = (path(2), value_list(st, &step)) else {
                eprintln!("  query step {n}: value list not built");
                return None;
            };
            vals.extend(list_entries(&dest, &list));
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
            let op = step.get(&0).and_then(|v| v.first().copied());
            eprintln!("  query step {n}: opcode {op:02x?} without source or destination");
            for e in program {
                eprintln!("    {} {:02x?}", crate::stack::show(&e.path), e.item);
            }
            return None;
        };
        if op == SAME_VALUE {
            let found = !same_value(st, program, &table, &src, &step).is_empty();
            vals.push(Entry {
                path: dest.clone(),
                item: vec![0x80],
            });
            vals.push(Entry {
                path: dest,
                item: fmp12::write::encode(&fmp12::write::Item::Kv {
                    key: 0,
                    data: fmp12::save::len_int(u64::from(found)),
                }),
            });
            continue;
        }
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
            // The source is an earlier step's result or a set the client sent.
            PROJECT => out
                .get(&src)
                .map(|(_, ids)| ids.clone())
                .unwrap_or_else(|| ids_at(program, &src)),
            JOIN => {
                // One pair per value 1, 2, … (find.md §5).
                let pred: Vec<Pair> = path(3)
                    .map(|p| {
                        kv(program, &p)
                            .values()
                            .flat_map(|v| predicate(v))
                            .collect()
                    })
                    .unwrap_or_default();
                join(st, program, &out, &src, &table, &pred)
            }
            _ => {
                eprintln!("  query step {n}: opcode {op:#04x} not supported");
                return None;
            }
        };
        out.insert(dest, (table, ids));
    }
    let mut es = vec![Entry {
        path: vec![vec![3]],
        item: vec![0x80],
    }];
    // A destination outside `[3]` is no part of the reply.
    es.extend(vals.into_iter().filter(|e| e.path.starts_with(&[vec![3]])));
    for (p, (_, ids)) in out.iter().filter(|(p, _)| p.len() > 1 && p[0] == [3]) {
        es.push(Entry {
            path: p.clone(),
            item: vec![0x80],
        });
        es.extend(store::id_set_entries(p, ids));
    }
    fmp12::write::sort(&mut es);
    Some(store::stream(es.iter(), 1))
}

/// The check of a field validated as unique, asked before the commit: the
/// records that hold the value whose index key is at `src`, but for the
/// ones named at key 16 (the record being committed).
fn same_value(
    st: &mut Seen,
    program: &[Entry],
    table: &[u8],
    src: &[Vec<u8>],
    step: &BTreeMap<u32, Vec<u8>>,
) -> Ids {
    let int = |v: &Vec<u8>| fmp12::path_int(store::components(v).first()?);
    let Some(field) = step.get(&9).and_then(int) else {
        return Ids::new();
    };
    // `18`, the length, the key.
    let mut keys = program.iter().filter(|e| e.path == src);
    let key = keys.find_map(|e| e.item.strip_prefix(&[0x18]).and_then(|b| b.get(1..)));
    let mut ids = key
        .and_then(|k| st.index(table, field).get(&(0, k.to_vec())).cloned())
        .unwrap_or_default();
    let own = step
        .get(&16)
        .map(|v| store::components(v))
        .unwrap_or_default();
    for e in program.iter().filter(|e| e.path == own) {
        if let Some((k, _)) = store::entry_item(e)
            && let Some(id) = k.full.last().and_then(|k| fmp12::path_int(k))
        {
            ids.remove(&id);
        }
    }
    ids
}

/// The program holds a step that writes: an insertion or a new id.
pub fn changes_structure(program: &[Entry]) -> bool {
    steps(program).values().any(|step| {
        matches!(
            step.get(&0).and_then(|v| v.first()),
            Some(&(INSERT | ALLOCATE))
        )
    })
}

/// A structure step (schema.md §5): `0x2A` reads a value (key 1: the
/// node's path, then the value key), `0x29` tells whether a node exists
/// (key 1), `0x2B` allocates a catalogue id (key 10: the catalogue C, a
/// length-prefixed integer; `[C].[1]` key 0 is the last id used; keys 13
/// and 14: where the new id and the catalogue's modification count + 1
/// go), `0x28` copies the program's node at key 1 into the file at key 2.
/// A result is key 0 of its destination node.
fn structure(
    st: &mut Seen,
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
            let found = path(1).is_some_and(|p| st.exists(&p));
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

/// `0x0F`: the value of a summary field over a found set (find.md §6).
/// Key 10 names the field (table key, field key, u16 repetition); the
/// step's node `[1]` holds the found set at `[5]` (all the records of the
/// table when `[5]` is empty); key 21 is the current record, where running
/// totals and counts stop and whose value a fraction of total divides.
/// The text is the number as FileMaker writes it, `.` as decimal point.
fn summary(
    st: &Seen,
    program: &[Entry],
    at: &[Vec<u8>],
    step: &BTreeMap<u32, Vec<u8>>,
) -> Option<String> {
    use cal02::{Context, Number};
    use fmp12::schema::SummaryOp as Op;
    let mut spec = step.get(&10)?.as_slice();
    let (table, field) = (key_int(&mut spec)?, key_int(&mut spec)?);
    let def = st.field(table, field)?;
    let s = def.summary()?;
    let tkey = fmp12::save::path_elem(table);
    if st.view.hides(&tkey, field) {
        return Some(String::new());
    }
    let set = [at, &[vec![1], vec![5]]].concat();
    let found = if program.iter().any(|e| e.path == set && e.item != [0x80]) {
        ids_at(program, &set)
    } else {
        st.all_records(&tkey)
    };
    // ponytail: running summaries in record-id order; a sorted found set
    // is summarised by the client, which then has every record.
    let current = step.get(&0x15).and_then(|v| fmp12::save::read_len_int(v));
    let upto = |r: u32| !def.summary_running() || current.is_none_or(|c| u64::from(r) <= c);
    let (_, _, values) = st.values(&tkey, s.field)?;
    let texts: Vec<(u32, &String)> = values
        .iter()
        .filter(|(r, t)| found.contains(r) && !t.is_empty() && upto(**r))
        .map(|(r, t)| (*r, t))
        .collect();
    let loc = st.number_locale();
    let num = |t: &str| cal02::text_to_number(t, &loc).ok().flatten();
    let nums: Vec<Number> = texts.iter().filter_map(|(_, t)| num(t)).collect();
    let ctx = Context::default();
    let int = |n: usize| Number::from_i64(n as i64);
    let sum = || {
        nums.iter()
            .try_fold(None::<Number>, |a, x| match a {
                None => Some(Some(x.clone())),
                Some(a) => a.add(x).ok().map(Some),
            })
            .flatten()
    };
    let pick = |greater: bool| {
        nums.iter().cloned().reduce(|a, b| {
            if b.compare(&a).is_gt() == greater {
                b
            } else {
                a
            }
        })
    };
    let value = match s.op {
        Op::Count => Some(int(texts.len())),
        Op::List => {
            return Some(
                texts
                    .iter()
                    .map(|(_, t)| t.as_str())
                    .collect::<Vec<_>>()
                    .join("\r"),
            );
        }
        Op::Total => sum(),
        Op::Average => sum().and_then(|t| t.div(&int(nums.len()), &ctx).ok()),
        Op::Minimum => pick(false),
        Op::Maximum => pick(true),
        // √((nΣx² − (Σx)²) / (n(n − 1))), or n² by population.
        Op::StandardDeviation if nums.len() < 2 => None,
        Op::StandardDeviation => (|| {
            let n = int(nums.len());
            let sq: Vec<Number> = nums.iter().map(|x| x.mul(x).ok()).collect::<Option<_>>()?;
            let s2 = sq.iter().try_fold(Number::zero(), |a, x| a.add(x).ok())?;
            let s1 = sum()?;
            let top = n.mul(&s2).ok()?.sub(&s1.mul(&s1).ok()?).ok()?;
            let m = if def.summary_population() {
                n.clone()
            } else {
                n.sub(&int(1)).ok()?
            };
            top.div(&n.mul(&m).ok()?, &ctx).ok()?.sqrt(&ctx).ok()
        })(),
        Op::FractionOfTotal => {
            let mine = current
                .and_then(|c| values.get(&u32::try_from(c).ok()?))
                .and_then(|t| num(t));
            mine.zip(sum()).and_then(|(x, t)| x.div(&t, &ctx).ok())
        }
    };
    let dot = cal02::Locale {
        decimal: '.',
        month_first: false,
    };
    Some(value.map(|v| v.to_text(&dot)).unwrap_or_default())
}

/// One row of a value list: the record it was read from, the first
/// field's index key, the texts of the first and second fields.
struct Row {
    record: u32,
    key: Vec<u8>,
    texts: Vec<String>,
}

/// `0x13`: a value list fed by a field (find.md §8). Key 5 is the table,
/// key 9 the field, keys 11 and 12 the optional second field. One row per
/// key of the field's value index, empty values left out, in key order;
/// each row comes from the lowest record id under its key: for a text
/// field the line that gave the key, then that record's second field.
/// Dates are written in the file's date format, other values as stored.
fn value_list(st: &Seen, step: &BTreeMap<u32, Vec<u8>>) -> Option<Vec<Row>> {
    let int = |k: u32| {
        let c = store::components(step.get(&k)?);
        fmp12::path_int(c.first()?)
    };
    let (table, field) = (int(5)?, int(9)?);
    let tkey = fmp12::save::path_elem(table);
    let (ty, lang, values) = st.values(&tkey, field)?;
    let second = match (int(11), int(12)) {
        (Some(t), Some(f)) => Some(st.values(&fmp12::save::path_elem(t), f)?),
        _ => None,
    };
    let loc = st.number_locale();
    let mut rows: BTreeMap<Vec<u8>, Row> = BTreeMap::new();
    for (&record, text) in &values {
        let lines: Vec<&str> = if ty == fmp12::schema::DataType::Text {
            text.split('\r').collect()
        } else {
            vec![text.as_str()]
        };
        for line in lines {
            for (_, key) in store::index_keys(line, ty, lang, &loc)
                .into_iter()
                .filter(|(sub, k)| *sub == 0 && *k != EMPTY)
            {
                rows.entry(key.clone()).or_insert_with(|| {
                    let mut texts = vec![shown(st, line, ty)];
                    if let Some((ty2, _, v2)) = &second {
                        let t = v2.get(&record).map_or("", String::as_str);
                        texts.push(shown(st, t, *ty2));
                    }
                    Row { record, key, texts }
                });
            }
        }
    }
    Some(rows.into_values().collect())
}

/// A value as a value list carries it: a date in the file's format
/// (`5/11/1930` → `05/11/1930`), anything else as stored.
// ponytail: times and timestamps as stored; not captured yet.
fn shown(st: &store::Store, text: &str, ty: fmp12::schema::DataType) -> String {
    let ctx = cal15::Ctx {
        locale: st.locale(),
        current_year: crate::calc::current_year(),
    };
    match ty {
        fmp12::schema::DataType::Date => cal15::text::parse_date(text, &ctx)
            .map(|(serial, _)| cal15::text::format_date(serial, None, st.locale())),
        _ => None,
    }
    .unwrap_or_else(|| text.to_string())
}

/// The reply node of a value list at `dest`: key 0 the rows (record id
/// and index key as one-component keys, then each text as u32 length and
/// UTF-8), key 255 the row count as u64. Rows over 1000 octets go to the
/// node `[dest].[0]`: key 0 their length (u32), keys 1… 1000-octet parts.
fn list_entries(dest: &Key, rows: &[Row]) -> Vec<Entry> {
    use fmp12::write::{Item, encode};
    let key = |c: &[u8], out: &mut Vec<u8>| {
        out.extend_from_slice(&[c.len() as u8 + 1, c.len() as u8]);
        out.extend_from_slice(c);
    };
    let mut blob = Vec::new();
    for r in rows {
        key(&fmp12::save::path_elem(r.record), &mut blob);
        key(&r.key, &mut blob);
        for t in &r.texts {
            blob.extend_from_slice(&(t.len() as u32).to_be_bytes());
            blob.extend_from_slice(t.as_bytes());
        }
    }
    let kv = |path: &Key, key: u32, data: Vec<u8>| Entry {
        path: path.clone(),
        item: encode(&Item::Kv { key, data }),
    };
    let mark = |path: &Key| Entry {
        path: path.clone(),
        item: vec![0x80],
    };
    let mut es = vec![mark(dest)];
    if blob.len() <= 1000 {
        es.push(kv(dest, 0, blob));
    } else {
        let long = [&dest[..], &[vec![0]]].concat();
        es.push(mark(&long));
        es.push(kv(&long, 0, (blob.len() as u32).to_be_bytes().to_vec()));
        for (i, part) in blob.chunks(1000).enumerate() {
            es.push(kv(&long, i as u32 + 1, part.to_vec()));
        }
    }
    es.push(kv(dest, 0xFF, (rows.len() as u64).to_be_bytes().to_vec()));
    es
}

/// One key of a step value: u8 octet count, components; the last
/// component as an integer.
fn key_int(b: &mut &[u8]) -> Option<u32> {
    let (&n, rest) = b.split_first()?;
    let k = rest.get(..usize::from(n))?;
    *b = &rest[usize::from(n)..];
    store::components(k).last().and_then(|c| fmp12::path_int(c))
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
    store::ids_in(
        program
            .iter()
            .filter(|e| e.path == path)
            .map(|e| e.item.as_slice()),
    )
}

/// `0x0A`: the records of `master` that every finder of the request at
/// `src` matches.
fn find(st: &mut Seen, program: &[Entry], src: &[Vec<u8>], mut master: Ids) -> Ids {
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

/// Comparison code of a pair that matches every record (`×`).
const CARTESIAN: u8 = 6;

/// `source op target` on index keys, which sort as the values do. Codes as
/// in the file's relationships: 1 `≠`, 2 `<`, 3 `≤`, 4 `>`, 5 `≥` (find.md §5).
fn compare(op: u8, source: &[u8], target: &[u8]) -> bool {
    match op {
        1 => source != target,
        2 => source < target,
        3 => source <= target,
        4 => source > target,
        5 => source >= target,
        _ => source == target,
    }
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
    st: &mut Seen,
    program: &[Entry],
    out: &BTreeMap<Key, (Vec<u8>, Ids)>,
    src: &[Vec<u8>],
    table: &[u8],
    pred: &[Pair],
) -> Ids {
    if pred.is_empty() || pred.iter().any(|p| p.op > CARTESIAN) {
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
        // Pairs on one target field must hold for the same key of that
        // field: `≥ a` and `≤ b` make a range (type-ahead portals), not two
        // tests that different values of a multi-line field could pass.
        let fields: BTreeSet<u32> = pred.iter().map(|p| p.target).collect();
        for field in fields {
            let pairs: Vec<(u8, BTreeSet<Vec<u8>>)> = pred
                .iter()
                .filter(|p| p.target == field && p.op != CARTESIAN)
                .map(|p| (p.op, g.get(&p.source).cloned().unwrap_or_default()))
                .collect();
            let ids: Ids = match pairs.as_slice() {
                [] => st.all_records(table),
                [(0, keys)] => {
                    let idx = st.index(table, field);
                    keys.iter()
                        .filter_map(|k| idx.get(&(0, k.clone())))
                        .flatten()
                        .copied()
                        .collect()
                }
                // ponytail: scans the whole target index; a range lookup on
                // the smallest and largest source key if it gets slow.
                _ => st
                    .index(table, field)
                    .iter()
                    .filter(|((sub, t), _)| {
                        *sub == 0
                            && t[..] != EMPTY
                            && pairs
                                .iter()
                                .all(|(op, keys)| keys.iter().any(|s| compare(*op, s, t)))
                    })
                    .flat_map(|(_, r)| r.iter().copied())
                    .collect(),
            };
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
    /// Kind 9: per date or time component (year, month, day, unknown,
    /// hour, minute, second, microsecond), the lowest and highest value;
    /// a record matches when its value is in every range, component by
    /// component.
    pub ranges: Vec<([u32; 8], [u32; 8])>,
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
    /// Where a word starts: the text that follows, if it starts with a
    /// letter or digit, has none just before it.
    Start,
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
            ranges: Vec::new(),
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
                        6 => Atom::Start,
                        _ => return None,
                    });
                }
            }
            // A date or time pattern with free components (`*/11/*`):
            // u8, then per range u16, u8 `0f`, u8, u32, the lowest and
            // the highest point, and a closing u16 (to verify).
            9 => {
                r.u8()?;
                r.take(2)?;
                while !r.0.is_empty() {
                    r.take(6)?;
                    f.ranges.push((r.point()?, r.point()?));
                    r.take(2)?;
                }
            }
            _ => {
                f.low = r.key()?;
                f.high = r.key()?;
            }
        }
        Some(f)
    }

    /// The records of the finder's table that it matches.
    fn eval(&self, st: &mut Seen) -> Ids {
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
                let pattern = compile(&self.pattern, lang);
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
                    if parts.iter().any(|p| matches(&pattern, &units(p, lang))) {
                        out.insert(r);
                    }
                }
                out
            }
            9 => {
                let Some((ty, _, values)) = st.values(&self.table, self.field) else {
                    return Ids::new();
                };
                let loc = st.locale();
                values
                    .into_iter()
                    .filter(|(_, text)| {
                        parts(text, ty, loc).is_some_and(|c| {
                            self.ranges.iter().all(|(lo, hi)| {
                                (0..8).all(|i| c[i].is_none_or(|v| lo[i] <= v && v <= hi[i]))
                            })
                        })
                    })
                    .map(|(r, _)| r)
                    .collect()
            }
            k => {
                eprintln!("  finder kind {k} not supported");
                Ids::new()
            }
        }
    }
}

/// A stored date or time value's components in kind 9 order, read in the
/// file's date order; a component the type lacks (the date of a time) is
/// `None` and matches any range.
// ponytail: dates and times only; timestamps find nothing yet.
fn parts(
    text: &str,
    ty: fmp12::schema::DataType,
    loc: &'static fmlocale::LocaleElements,
) -> Option<[Option<u32>; 8]> {
    use fmp12::schema::DataType as D;
    let ctx = cal15::Ctx {
        locale: loc,
        current_year: crate::calc::current_year(),
    };
    let mut c = [None; 8];
    match ty {
        D::Date => {
            let (serial, _) = cal15::text::parse_date(text, &ctx)?;
            let (y, m, d) = cal15::cal::ymd(serial);
            c[..3].copy_from_slice(&[y, m, d].map(|v| u32::try_from(v).ok()));
        }
        D::Time => {
            let (us, _) = cal15::text::parse_time(text, &ctx)?;
            let s = us.div_euclid(1_000_000);
            let v = [s / 3600, s / 60 % 60, s % 60, us.rem_euclid(1_000_000)];
            for (i, x) in v.into_iter().enumerate() {
                c[4 + i] = u32::try_from(x).ok();
            }
        }
        _ => return None,
    }
    Some(c)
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

/// A pattern element, a text as its characters' weights.
enum Unit {
    Text(Vec<Vec<u8>>),
    One,
    Digit,
    Any,
    /// At most this many characters.
    Optional(usize),
    /// No letter or digit just before.
    Start,
}

fn compile(pattern: &[Atom], lang: Lang) -> Vec<Unit> {
    let mut out: Vec<Unit> = Vec::new();
    for (i, a) in pattern.iter().enumerate() {
        let next = match a {
            Atom::Start => match pattern.get(i + 1) {
                Some(Atom::Text(t)) if t.starts_with(char::is_alphanumeric) => Unit::Start,
                _ => continue,
            },
            Atom::Text(t) => Unit::Text(units(t, lang).into_iter().map(|c| c.1).collect()),
            Atom::One => Unit::One,
            Atom::Digit => Unit::Digit,
            Atom::Any => Unit::Any,
            Atom::Optional => Unit::Optional(1),
        };
        // Elements that a text of any length passes are merged, so that a
        // pattern longer than the text soon fails.
        match (out.last_mut(), &next) {
            (Some(Unit::Any), Unit::Any | Unit::Optional(_)) => {}
            (Some(Unit::Optional(n)), Unit::Optional(_)) => *n += 1,
            (_, Unit::Text(t)) if t.is_empty() => {}
            _ => out.push(next),
        }
    }
    out
}

/// Whether `pattern` matches all of `u`, case and accents compared as the
/// index compares them. The positions that the elements so far can reach
/// are kept, so the time is the pattern's length times the text's.
fn matches(pattern: &[Unit], u: &[(char, Vec<u8>)]) -> bool {
    let n = u.len();
    let mut at = vec![false; n + 1];
    at[0] = true;
    // Moves on by one character that `ok` accepts.
    let step = |at: &[bool], ok: &dyn Fn(char) -> bool| -> Vec<bool> {
        (0..=n)
            .map(|i| i > 0 && at[i - 1] && ok(u[i - 1].0))
            .collect()
    };
    for p in pattern {
        at = match p {
            Unit::Text(t) => (0..=n)
                .map(|i| {
                    i >= t.len()
                        && at[i - t.len()]
                        && u[i - t.len()..i].iter().zip(t).all(|(a, b)| a.1 == *b)
                })
                .collect(),
            Unit::Start => (0..=n)
                .map(|i| at[i] && (i == 0 || !u[i - 1].0.is_alphanumeric()))
                .collect(),
            Unit::One => step(&at, &|_| true),
            Unit::Digit => step(&at, &|c| c.is_ascii_digit()),
            Unit::Optional(most) => {
                let mut last = None;
                (0..=n)
                    .map(|i| {
                        if at[i] {
                            last = Some(i);
                        }
                        last.is_some_and(|l| i - l <= *most)
                    })
                    .collect()
            }
            Unit::Any => {
                let first = at.iter().position(|x| *x).unwrap_or(n + 1);
                (0..=n).map(|i| i >= first).collect()
            }
        };
        if !at.contains(&true) {
            return false;
        }
    }
    at[n]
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

    /// A kind 9 point: seven u16 components and a u32 (microseconds).
    fn point(&mut self) -> Option<[u32; 8]> {
        let mut p = [0; 8];
        for v in p.iter_mut().take(7) {
            *v = u32::from(u16::from_be_bytes(self.take(2)?.try_into().ok()?));
        }
        p[7] = u32::from_be_bytes(self.take(4)?.try_into().ok()?);
        Some(p)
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
    use crate::store::Store;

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
        // `06`: the start of a word.
        let m = Finder::parse(&hex(
            "08 00 00 03 02 80 01 02 01 08 00 01 00 02 06 00 00 02 3f 29 00",
        ))
        .unwrap_or_else(|| panic!());
        assert_eq!(m.pattern, [Atom::Start, Atom::Text("es".into())]);
    }

    #[test]
    fn patterns_match() {
        let l = Lang::English;
        let hit = |p: &[Atom], t: &str| matches(&compile(p, l), &units(t, l));
        let text = |t: &str| Atom::Text(t.into());
        let p = [Atom::Any, text("sin"), Atom::Any];
        assert!(hit(&p, "Helsinki"));
        assert!(!hit(&p, "London"));
        let p = [text("item"), Atom::Digit];
        assert!(hit(&p, "Item3"));
        assert!(!hit(&p, "Items"));
        assert!(hit(&[text("Lond"), Atom::One, text("es")], "Londres"));
        let p = [text("colo"), Atom::Optional, text("r")];
        assert!(hit(&p, "color") && hit(&p, "colour") && !hit(&p, "coloxxr"));
        assert!(hit(&[], "") && !hit(&[], "a") && hit(&[Atom::Any], ""));
        // A word starts there; before punctuation it asks nothing.
        let p = |t| [Atom::Any, Atom::Start, text(t), Atom::Any];
        assert!(hit(&p("two"), "S-two") && hit(&p("two"), "two-S"));
        assert!(!hit(&p("wo"), "S-two") && hit(&p("-two"), "S-two"));
    }

    /// Patterns made to be slow or to nest: neither the stack nor the time
    /// grows with them out of measure.
    #[test]
    fn hostile_patterns_end_soon() {
        let l = Lang::English;
        let hit = |p: &[Atom], t: &str| matches(&compile(p, l), &units(t, l));
        let t = std::time::Instant::now();
        assert!(hit(&vec![Atom::Optional; 65_535], ""));
        // Optional characters over many records, apart or with texts that
        // weigh nothing between them.
        let empty = [Atom::Optional, Atom::Text(String::new())].into_iter();
        for p in [
            vec![Atom::Optional; 65_535],
            empty.cycle().take(60_000).collect(),
        ] {
            let p = compile(&p, l);
            let u = units("twenty characters ab", l);
            assert!((0..5_000).all(|_| matches(&p, &u)));
        }
        let two = [Atom::Any, Atom::Text("a".into()), Atom::Optional];
        let two = [&two[..], &[Atom::Optional]].concat();
        assert!(hit(&two, "a") && hit(&two, "abc") && !hit(&two, "abcd"));
        let mut p = Vec::new();
        for _ in 0..4 {
            p.extend([Atom::Any, Atom::Text("a".into())]);
        }
        p.extend([Atom::Any, Atom::Text("b".into())]);
        assert!(!hit(&p, &"a".repeat(10_000)));
        assert!(t.elapsed().as_secs() < 5, "{:?}", t.elapsed());
    }

    /// A finder's common part: kind, scope, flags, table, field, rep 1.
    fn head(kind: u8, table: u32, field: u32) -> Vec<u8> {
        let mut b = vec![kind, 1, 0];
        for k in [table, field] {
            let c = fmp12::save::path_elem(k);
            b.extend([c.len() as u8 + 1, c.len() as u8]);
            b.extend(c);
        }
        b.extend([0, 1]);
        b
    }

    #[test]
    fn unstored_calculations_and_date_patterns() {
        let s = crate::calc::sample::build("find");
        let mut st = Store::open(&s.path).unwrap_or_else(|e| panic!("{e}"));
        // Len = Length ( Name ) is 5: the host evaluates the formula.
        let five = fmstore::index::typed_keys(
            "5",
            fmstore::fields::DataType::Number,
            &cal02::Locale {
                decimal: '.',
                month_first: true,
            },
        );
        let mut b = head(0, s.table, s.len);
        b.extend([five[0].len() as u8 + 1, five[0].len() as u8]);
        b.extend(&five[0]);
        b.extend([1, 0]);
        let f = Finder::parse(&b).unwrap_or_else(|| panic!());
        assert_eq!(
            f.eval(&mut Seen {
                st: &mut st,
                view: &Default::default()
            }),
            Ids::from([2])
        );

        // Born `*/12/*`: one full range, then month 12 to 12.
        let point = |p: [u16; 7], us: u32| {
            let mut v: Vec<u8> = p.iter().flat_map(|x| x.to_be_bytes()).collect();
            v.extend(us.to_be_bytes());
            v
        };
        let hi = |m: u16| point([4000, m, 31, 0, 23, 59, 59], 999_999);
        let mut b = head(9, s.table, s.born);
        b.extend([1, 0, 1]);
        for (c, lo_m, hi_m) in [(7, 1, 12), (5, 12, 12)] {
            b.extend([0x0f, c, 0, 0, 0, 0]);
            b.extend(point([1, lo_m, 1, 0, 0, 0, 0], 0));
            b.extend(hi(hi_m));
            b.extend([0, 1]);
        }
        let f = Finder::parse(&b).unwrap_or_else(|| panic!());
        assert_eq!(f.ranges.len(), 2);
        assert_eq!(
            f.eval(&mut Seen {
                st: &mut st,
                view: &Default::default()
            }),
            Ids::from([1, 2])
        );
    }

    #[test]
    fn comparative_and_cartesian_joins() {
        let s = crate::calc::sample::build("join");
        let mut st = Store::open(&s.path).unwrap_or_else(|e| panic!("{e}"));
        let t = fmp12::save::path_elem(s.table);
        let src: Key = vec![vec![9]];
        // Names: 1 Ada, 2 Grace, 3 Alan. `source op target` on Name.
        let mut run = |from: &[u32], ops: &[u8]| {
            let out = BTreeMap::from([(src.clone(), (t.clone(), from.iter().copied().collect()))]);
            let pred: Vec<Pair> = ops
                .iter()
                .map(|&op| Pair {
                    op,
                    target: s.name,
                    source: s.name,
                })
                .collect();
            let view = Default::default();
            let mut st = Seen {
                st: &mut st,
                view: &view,
            };
            join(&mut st, &[], &out, &src, &t, &pred)
        };
        assert_eq!(run(&[2], &[0]), Ids::from([2]));
        assert_eq!(run(&[1], &[1]), Ids::from([2, 3]));
        assert_eq!(run(&[2], &[2]), Ids::new());
        assert_eq!(run(&[2], &[3]), Ids::from([2]));
        assert_eq!(run(&[2], &[4]), Ids::from([1, 3]));
        assert_eq!(run(&[2], &[5]), Ids::from([1, 2, 3]));
        assert_eq!(run(&[1], &[6]), Ids::from([1, 2, 3]));
        // A range from two pairs (type-ahead portals): with sources Ada and
        // Alan, Ada ≤ name ≤ Alan holds for one key of each record.
        assert_eq!(run(&[1, 3], &[5, 3]), Ids::from([1, 3]));
    }

    #[test]
    fn projection_of_a_set_the_client_sent() {
        let s = crate::calc::sample::build("project");
        let mut st = Store::open(&s.path).unwrap_or_else(|e| panic!("{e}"));
        let t = fmp12::save::path_elem(s.table);
        let at = |p: &[u8]| p.iter().map(|&c| vec![c]).collect::<Key>();
        let mut table = vec![0x06, 0x05, t.len() as u8 + 1, t.len() as u8];
        table.extend(&t);
        let mut program: Vec<Entry> = ["01 00 0b", "03 01 01 02 01 01", "03 02 01 03 01 01"]
            .iter()
            .map(|h| hex(h))
            .chain([table])
            .map(|item| Entry {
                path: at(&[1, 1]),
                item,
            })
            .collect();
        let ids = Ids::from([1, 3]);
        program.extend(store::id_set_entries(&at(&[2, 1]), &ids));
        let out = st.query(&program).unwrap_or_else(|| panic!("refused"));
        let want = store::id_set_entries(&at(&[3, 1]), &ids);
        assert!(!want.is_empty());
        for e in want {
            assert!(out.windows(e.item.len()).any(|w| w == e.item), "{out:02x?}");
        }
    }

    #[test]
    fn unsupported_steps_refuse_the_program() {
        let s = crate::calc::sample::build("unsupported");
        let mut st = Store::open(&s.path).unwrap_or_else(|e| panic!("{e}"));
        let step = |item: &str| Entry {
            path: vec![vec![1], vec![1]],
            item: hex(item),
        };
        // Opcode 0x0D (sort, never sent) with a destination and no source.
        let program = [step("01 00 0d"), step("03 02 01 03 01 01")];
        assert_eq!(st.query(&program), None);
        // An empty program still answers an empty node [3].
        assert!(st.query(&[]).is_some());
    }

    #[test]
    fn summaries_over_found_sets() {
        use fmp12::schema::{DataType, SummaryOp as Op};
        use fmp12::schema_edit::{Editor, FieldSpec};
        let new = fmp12::schema_edit::new_file("Sales").unwrap_or_else(|e| panic!("{e:?}"));
        let file = fmp12::File::from_bytes(new).unwrap_or_else(|e| panic!("{e}"));
        let mut ed = Editor::open(&file).unwrap_or_else(|e| panic!("{e}"));
        let t = ed.table_id("Sales").unwrap_or_else(|| panic!());
        let amount = ed
            .add_field(t, &FieldSpec::new("Amount", DataType::Number))
            .unwrap_or_else(|e| panic!("{e}"));
        let mut sums = BTreeMap::new();
        for (name, op, running) in [
            ("Total", Op::Total, false),
            ("Cnt", Op::Count, false),
            ("Avg", Op::Average, false),
            ("Mx", Op::Maximum, false),
            ("Mn", Op::Minimum, false),
            ("SD", Op::StandardDeviation, false),
            ("Frac", Op::FractionOfTotal, false),
            ("Run", Op::Total, true),
        ] {
            let mut f = FieldSpec::summary(name, op, amount);
            if let fmp12::schema_edit::FieldType::Summary { running: r, .. } = &mut f.field_type {
                *r = running;
            }
            sums.insert(name, ed.add_field(t, &f).unwrap_or_else(|e| panic!("{e}")));
        }
        let file = ed
            .finish()
            .and_then(fmp12::File::from_bytes)
            .unwrap_or_else(|e| panic!("{e}"));
        let records = [3, 1, 4, 1, 5]
            .iter()
            .enumerate()
            .map(|(i, a)| (i as u32 + 1, BTreeMap::from([(amount, a.to_string())])))
            .collect();
        let dir = std::env::temp_dir().join(format!("bcsrv-sum-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        let path = dir.join("Sum.fmp12");
        let bytes = fmp12::save::save_records(&file, &BTreeMap::from([(t, records)]));
        std::fs::write(&path, bytes.unwrap_or_else(|e| panic!("{e}")))
            .unwrap_or_else(|e| panic!("{e}"));
        let mut st = Store::open(&path).unwrap_or_else(|e| panic!("{e}"));

        // A program as FileMaker Pro sends it (find.md §6): table and field
        // keys, the found set at [1].[1].[1].[5], the current record.
        let at = |p: &[u8]| p.iter().map(|&c| vec![c]).collect::<Key>();
        let kv = |path: &[u8], key: u32, data: Vec<u8>| Entry {
            path: at(path),
            item: fmp12::write::encode(&fmp12::write::Item::Kv { key, data }),
        };
        let mark = |path: &[u8]| Entry {
            path: at(path),
            item: vec![0x80],
        };
        // The table as a three-octet path integer, as in the captures.
        let tk = [0xd0, ((t - 0x80) >> 8) as u8, (t - 0x80) as u8];
        let program = |field: u32, current: u64, set: &[u32]| {
            let mut spec = vec![tk.len() as u8 + 1, tk.len() as u8];
            spec.extend(&tk);
            let fk = fmp12::save::path_elem(field);
            spec.extend([fk.len() as u8 + 1, fk.len() as u8]);
            spec.extend(fk);
            spec.extend([0, 1]);
            let mut p = vec![
                mark(&[1]),
                mark(&[1, 1]),
                kv(&[1, 1], 0, vec![SUM]),
                kv(&[1, 1], 2, hex("01 03 01 01")),
                kv(&[1, 1], 10, spec),
                kv(&[1, 1], 0x15, fmp12::save::len_int(current)),
                mark(&[1, 1, 1]),
                mark(&[1, 1, 1, 5]),
            ];
            if !set.is_empty() {
                p.extend(store::id_set_entries(
                    &at(&[1, 1, 1, 5]),
                    &set.iter().copied().collect(),
                ));
            }
            fmp12::write::sort(&mut p);
            p
        };
        let text = |reply: Vec<u8>| -> String {
            // 80 20 01 80 <key 0: u32 length + text> <key 0x12 = 21> 40 40
            let v = fmstore::stream::decode(&reply).unwrap_or_else(|e| panic!("{e:?}"));
            let found = v.iter().find_map(|i| match &i.event {
                fmstore::stream::Event::Value { key, value, .. } if key == &[0] => {
                    Some(value.clone())
                }
                _ => None,
            });
            String::from_utf8(found.unwrap_or_else(|| panic!("{reply:02x?}"))[4..].to_vec())
                .unwrap_or_else(|e| panic!("{e}"))
        };
        let mut get = |name: &str, current: u64, set: &[u32]| {
            text(
                st.query(&program(sums[name], current, set))
                    .unwrap_or_else(|| panic!("refused")),
            )
        };
        assert_eq!(get("Total", 1, &[]), "14");
        assert_eq!(get("Cnt", 1, &[]), "5");
        assert_eq!(get("Avg", 1, &[]), "2.8");
        assert_eq!(get("Mx", 1, &[]), "5");
        assert_eq!(get("Mn", 1, &[]), "1");
        assert_eq!(get("SD", 1, &[]), "1.7888543819998318");
        // Record 3 (4) over 14; the running total up to record 3.
        assert_eq!(get("Frac", 3, &[]), ".2857142857142857");
        assert_eq!(get("Run", 3, &[]), "8");
        // Over the found set {2, 4}.
        assert_eq!(get("Total", 2, &[2, 4]), "2");
        assert_eq!(get("Cnt", 2, &[2, 4]), "2");
        // The reply's shape, as FileMaker Server's.
        let r = st
            .query(&program(sums["Cnt"], 1, &[]))
            .unwrap_or_else(|| panic!());
        assert_eq!(
            r,
            hex("80 20 01 80 06 00 05 00 00 00 01 35 03 12 00 00 00 15 40 40")
        );
        let _ = std::fs::remove_dir_all(&dir);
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

    #[test]
    fn value_lists_from_fields() {
        use fmp12::schema::DataType;
        use fmp12::schema_edit::{Editor, FieldSpec};
        let new = fmp12::schema_edit::new_file("Items").unwrap_or_else(|e| panic!("{e:?}"));
        let file = fmp12::File::from_bytes(new).unwrap_or_else(|e| panic!("{e}"));
        let mut ed = Editor::open(&file).unwrap_or_else(|e| panic!("{e}"));
        let t = ed.table_id("Items").unwrap_or_else(|| panic!());
        let add = |ed: &mut Editor, name, ty| {
            ed.add_field(t, &FieldSpec::new(name, ty))
                .unwrap_or_else(|e| panic!("{e}"))
        };
        let code = add(&mut ed, "Code", DataType::Number);
        let name = add(&mut ed, "Name", DataType::Text);
        let file = ed
            .finish()
            .and_then(fmp12::File::from_bytes)
            .unwrap_or_else(|e| panic!("{e}"));
        let rows = [
            ("3", "Pear"),
            ("1", "apple"),
            ("2", "Apple"),
            ("4", ""),
            ("5", "Multi\rLine"),
        ];
        let records = rows
            .iter()
            .enumerate()
            .map(|(i, (c, n))| {
                let r = BTreeMap::from([(code, c.to_string()), (name, n.to_string())]);
                (i as u32 + 1, r)
            })
            .collect();
        let dir = std::env::temp_dir().join(format!("bcsrv-vl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        let path = dir.join("Vl.fmp12");
        let bytes = fmp12::save::save_records(&file, &BTreeMap::from([(t, records)]));
        std::fs::write(&path, bytes.unwrap_or_else(|e| panic!("{e}")))
            .unwrap_or_else(|e| panic!("{e}"));
        let mut st = Store::open(&path).unwrap_or_else(|e| panic!("{e}"));

        // As FileMaker Pro sends it (find.md §8): table, field, optional
        // second field, destination [3].[1].
        let tk = [0xd0, ((t - 0x80) >> 8) as u8, (t - 0x80) as u8];
        let one = |c: &[u8]| [&[c.len() as u8][..], c].concat();
        let step = |key: u32, data: Vec<u8>| Entry {
            path: vec![vec![1], vec![1]],
            item: fmp12::write::encode(&fmp12::write::Item::Kv { key, data }),
        };
        let program = |first: u32, second: Option<u32>| {
            let mut p = vec![
                step(0, vec![VALUE_LIST]),
                step(2, hex("01 03 01 01")),
                step(5, one(&tk)),
                step(9, one(&fmp12::save::path_elem(first))),
                step(10, vec![1]),
            ];
            if let Some(f) = second {
                p.push(step(11, one(&tk)));
                p.push(step(12, one(&fmp12::save::path_elem(f))));
            }
            p
        };
        let rows_of = |out: &[u8], texts_per_row: usize| {
            let es = store::parse_stream(&[vec![3]], out).unwrap_or_else(|e| panic!("{e}"));
            let v = kv(&es, &[vec![3], vec![1]]);
            let mut b = v[&0].as_slice();
            let mut got = Vec::new();
            while let Some((&n, rest)) = b.split_first() {
                let rec = fmp12::path_int(&rest[1..usize::from(n)]).unwrap_or(0);
                b = &rest[usize::from(n)..];
                let n = usize::from(b[0]);
                b = &b[1 + n..];
                let mut texts = Vec::new();
                for _ in 0..texts_per_row {
                    let l = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
                    texts.push(String::from_utf8_lossy(&b[4..4 + l]).into_owned());
                    b = &b[4 + l..];
                }
                got.push((rec, texts));
            }
            assert_eq!(v[&0xFF], (got.len() as u64).to_be_bytes());
            got
        };
        // Names: one row per index key (apple = Apple, from record 2),
        // a line per row, the empty value left out.
        let out = st.query(&program(name, None)).unwrap_or_else(|| panic!());
        let s = |r: u32, t: &[&str]| (r, t.iter().map(|x| x.to_string()).collect::<Vec<_>>());
        assert_eq!(
            rows_of(&out, 1),
            [
                s(2, &["apple"]),
                s(5, &["Line"]),
                s(5, &["Multi"]),
                s(1, &["Pear"])
            ]
        );
        // Codes with names, in number order.
        let out = st
            .query(&program(code, Some(name)))
            .unwrap_or_else(|| panic!());
        assert_eq!(
            rows_of(&out, 2),
            [
                s(2, &["1", "apple"]),
                s(3, &["2", "Apple"]),
                s(1, &["3", "Pear"]),
                s(4, &["4", ""]),
                s(5, &["5", "Multi\rLine"]),
            ]
        );
    }

    #[test]
    fn long_value_lists_are_split() {
        let rows: Vec<Row> = (1..=100)
            .map(|r| Row {
                record: r,
                key: vec![1, 0x13, r as u8],
                texts: vec![format!("value {r:03}")],
            })
            .collect();
        let dest: Key = vec![vec![3], vec![1]];
        let es = list_entries(&dest, &rows);
        let long: Key = vec![vec![3], vec![1], vec![0]];
        let parts = kv(&es, &long);
        let total = u32::from_be_bytes(parts[&0].as_slice().try_into().unwrap_or([0; 4]));
        let joined: Vec<u8> = (1..parts.len() as u32)
            .flat_map(|k| parts[&k].clone())
            .collect();
        assert_eq!(total as usize, joined.len());
        assert!(joined.len() > 1000 && parts[&1].len() == 1000);
        assert_eq!(kv(&es, &dest)[&0xFF], 100u64.to_be_bytes());
    }
}
