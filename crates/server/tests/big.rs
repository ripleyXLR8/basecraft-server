//! A hosted file of 40 000 records: past the record ids where the
//! record-id set needs pieces and record keys take three octets. Each
//! commit is written in place and must stay fast.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use basecraft_server::store::{Change, Found, Store};
use fmp12::save::path_elem;
use fmp12::schema::DataType;
use fmp12::schema_edit::{Editor, FieldSpec};
use fmp12::write::Entry;

const RECORDS: u32 = 40_000;
/// Debug build, one commit on a 40 000-record file.
const BOUND: Duration = Duration::from_secs(2);

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| panic!("{e:?}"))
}

/// A record's uploaded entries, as the client sends them.
fn record(tp: &[u8], id: u32, fields: &[(u32, &str)]) -> Vec<Entry> {
    let rec = vec![tp.to_vec(), vec![5], path_elem(id)];
    let mut out = vec![Entry {
        path: rec.clone(),
        item: vec![0x80],
    }];
    for (f, v) in fields {
        out.extend(fmp12::save::value_entries(&rec, *f, v));
    }
    out
}

fn timed(st: &mut Store, up: &[Entry], c: Change) -> Duration {
    let t = Instant::now();
    ok(st.commit(up, &[c]));
    let d = t.elapsed();
    eprintln!("commit: {d:?}");
    assert!(d < BOUND, "commit took {d:?}");
    d
}

#[test]
fn forty_thousand_records() {
    let dir = std::env::temp_dir().join(format!("bcsrv-big-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    ok(std::fs::create_dir_all(&dir));
    let path = dir.join("Big.fmp12");

    let file = ok(fmp12::File::from_bytes(ok(fmp12::schema_edit::new_file(
        "Items",
    ))));
    let mut ed = ok(Editor::open(&file));
    let table = ed.table_id("Items").unwrap_or_else(|| panic!("no table"));
    let name = ok(ed.add_field(table, &FieldSpec::new("Name", DataType::Text)));
    let mut indexed = FieldSpec::new("City", DataType::Text);
    indexed.storage.indexing = fmp12::schema::Indexing::All;
    let city = ok(ed.add_field(table, &indexed));
    let file = ok(ed.finish().and_then(fmp12::File::from_bytes));
    let towns = ["London", "Paris", "Berlin", "Madrid", "Rome"];
    let records: BTreeMap<u32, BTreeMap<u32, String>> = (1..=RECORDS)
        .map(|i| {
            let v = [
                (name, format!("Item {i}")),
                (city, towns[i as usize % 5].into()),
            ];
            (i, v.into_iter().collect())
        })
        .collect();
    let built = ok(fmp12::save::save_records(
        &file,
        &BTreeMap::from([(table, records)]),
    ));
    ok(std::fs::write(&path, built));

    let mut st = ok(Store::open(&path));
    let tp = path_elem(table);
    assert_eq!(st.all_records(&tp).len(), RECORDS as usize);

    // A record past 32 896 (where record keys collided before).
    let far = 39_999;
    let rec = vec![tp.clone(), vec![5], path_elem(far)];
    let want = fmp12::save::encode_text("Item 39999");
    match st.download(&rec) {
        Found::Node(b, _) => assert!(b.windows(want.len()).any(|w| w == want)),
        x => panic!("{x:?}"),
    }

    // A client that has cached every record, three of them outdated
    // (`COMPARE_MOD_COUNTS`): those are listed, wherever their id falls.
    let node = vec![tp.clone(), vec![5]];
    let old = [7, 300, 39_000];
    let kept = st.len_int(&rec, 252);
    let cached: Vec<Entry> = (1..=RECORDS)
        .map(|i| {
            let count = kept + u64::from(old.contains(&i));
            let count = fmp12::save::len_int(count);
            Entry {
                path: node.clone(),
                item: fmp12::save::kv_raw(&path_elem(i), &count),
            }
        })
        .collect();
    let t = Instant::now();
    let reply = st.stale(&cached);
    let took = t.elapsed();
    eprintln!("compare: {took:?}");
    assert!(took < BOUND * 5, "compare took {took:?}");
    let es = ok(basecraft_server::store::parse_stream(&[], &reply));
    let listed: Vec<_> = es.iter().filter(|e| e.path == node).collect();
    let want: Vec<Vec<u8>> = std::iter::once(vec![0x80])
        .chain(old.map(|i| fmp12::save::kv_raw(&path_elem(i), &[1, 1])))
        .collect();
    assert_eq!(
        listed.iter().map(|e| &e.item).collect::<Vec<_>>(),
        want.iter().collect::<Vec<_>>()
    );

    // Edit, create, delete: one commit each.
    let up = record(&tp, far, &[(name, "Edited"), (city, "Lisbon")]);
    let change = |record, delete| Change {
        table: tp.clone(),
        record,
        delete,
    };
    let edit = timed(&mut st, &up, change(far, false));
    let new = st.new_record_id(&tp);
    assert_eq!(new, RECORDS + 1);
    let up = record(&tp, new, &[(name, "New"), (city, "Oslo")]);
    let create = timed(&mut st, &up, change(new, false));
    let delete = timed(&mut st, &[], change(100, true));
    eprintln!("edit {edit:?}, create {create:?}, delete {delete:?}");

    // Reopened from disk: the count, the values, the counter, the index.
    let st = ok(Store::open(&path));
    assert_eq!(st.all_records(&tp).len(), RECORDS as usize);
    let f = ok(fmp12::File::open(&path));
    assert_eq!(f.unreached_leaves(), 0);
    assert_eq!(ok(fmp12::save::last_record_id(&f, table)), RECORDS + 1);
    let ids = ok(fmp12::save::read_ids(f.bytes(), &[tp.clone(), vec![13]]));
    let expect: BTreeSet<u32> = (1..=RECORDS + 1).filter(|i| *i != 100).collect();
    assert_eq!(ids, expect);
    let tables = ok(fmp12::schema::tables(&f));
    let t = tables
        .iter()
        .find(|t| t.id == table)
        .unwrap_or_else(|| panic!());
    let recs = ok(fmp12::schema::records(&f, t));
    assert_eq!(recs[&far][&city], "Lisbon");
    assert_eq!(recs[&new][&name], "New");
    assert!(!recs.contains_key(&100));
    let diff = ok(fmstore::index::verify_index(
        f.bytes(),
        table,
        city as u16,
        fmstore::index::Lang::English,
    ));
    assert!(diff.is_empty(), "{diff:?}");
    let _ = std::fs::remove_dir_all(dir);
}
