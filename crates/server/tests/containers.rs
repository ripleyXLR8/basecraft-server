//! Containers on the host (docs/protocol/containers.md): uploads into a
//! table's store, inside the file and outside it (open and secure
//! storage), use counts, partial downloads, external files. All bytes are
//! built here.

mod common;

use std::path::PathBuf;
use std::sync::Arc;

use basecraft_server::containers::{self, ALREADY_STORED};
use basecraft_server::hosting::Host;
use basecraft_server::perform::{Session, perform};
use basecraft_server::stack::Push;
use fmp12::containers::{Storage, Stored};
use fmp12::schema::DataType;
use fmp12::schema_edit::{Editor, FieldSpec};

const SALT: [u8; 16] = [7; 16];

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| panic!("{e:?}"))
}

/// The error-information block and its trailing octet (commands.md §1.3).
fn done() -> Vec<u8> {
    let mut b = vec![0; 20];
    b.extend([0xff, 0xff, 0]);
    b
}

struct T {
    dir: PathBuf,
    host: Arc<Host>,
    table: u32,
    pic: u32,
    open: u32,
    secure: u32,
}

impl Drop for T {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The common test file with three container fields: `Pic` (inside the
/// file), `PicOpen` (open storage) and `PicSec` (secure storage, fewer
/// folders).
fn setup(tag: &str) -> T {
    let (dir, fx) = common::build(tag);
    let path = dir.join("Test.fmp12");
    let file = ok(fmp12::File::open(&path));
    let mut ed = ok(Editor::open(&file));
    let mut add = |n: &str| ok(ed.add_field(fx.table, &FieldSpec::new(n, DataType::Container)));
    let (pic, open, secure) = (add("Pic"), add("PicOpen"), add("PicSec"));
    let file = ok(fmp12::File::from_bytes(ok(ed.finish())));
    // "Store container data externally" (field options byte 10 bit 4),
    // open storage bit 5, fewer folders byte 8 bit 2.
    let mut entries = ok(fmp12::write::entries_to_rewrite(&file));
    for e in &mut entries {
        let def = |f: u32| {
            vec![
                fmp12::save::path_elem(fx.table),
                vec![3],
                vec![5],
                fmp12::save::path_elem(f),
            ]
        };
        let bits = if e.path == def(open) {
            (0x30, 0)
        } else if e.path == def(secure) {
            (0x10, 0x04)
        } else {
            continue;
        };
        let Ok(chunks) = fmp12::chunk::parse(&e.item) else {
            continue;
        };
        if let Some(fmp12::Chunk::Kv { key: 2, data }) = chunks.first() {
            let mut o = data.to_vec();
            o[10] |= bits.0;
            o[8] |= bits.1;
            e.item = fmp12::save::kv_raw(&[2], &o);
        }
    }
    let bytes = ok(fmp12::write::build(
        &file.bytes()[..fmp12::SECTOR],
        &entries,
    ));
    ok(std::fs::write(&path, bytes));
    let host = Arc::new(ok(Host::open_dir(&dir, || 0x8786_5d2f)));
    let t = T {
        dir,
        host,
        table: fx.table,
        pic,
        open,
        secure,
    };
    let f = ok(fmp12::File::open(&path));
    let tables = ok(fmp12::schema::tables(&f));
    let fields = &tables
        .iter()
        .find(|x| x.id == t.table)
        .unwrap_or_else(|| panic!())
        .fields;
    assert_eq!(fields[&t.pic].external_storage(), None);
    assert_eq!(fields[&t.open].external_storage(), Some(Storage::Open));
    assert_eq!(
        fields[&t.secure].external_storage(),
        Some(Storage::Secure {
            fewer_folders: true
        })
    );
    t
}

/// A small PNG header and some octets: enough for FileMaker's own
/// picture checks, which the host does not make.
fn png(n: usize) -> Vec<u8> {
    let mut b = b"\x89PNG\r\n\x1a\n".to_vec();
    b.extend((0..n).map(|i| (i * 7 % 251) as u8));
    b
}

/// The stream FileMaker Pro sends in `UPLOAD_BINARY` for Insert File:
/// directory (key 2), MD5 (key 4), the `FILE` stream (inline, or sliced
/// under `[FILE]` past 1000 octets) and `FNAM`.
fn item(name: &str, data: &[u8]) -> Vec<u8> {
    let s = Stored::new(name, data.to_vec());
    let mut s = s;
    // Insert File keeps a picture as a file.
    let tag = s.tag().unwrap_or(*b"FILE");
    let d = s.streams.remove(&tag).unwrap_or_default();
    s.streams.retain(|t, _| t == b"FNAM");
    s.streams.insert(*b"FILE", d.clone());
    let fnam = s.streams[b"FNAM"].clone();
    let mut b = vec![0x80];
    b.extend(fmp12::save::kv_raw(&[2], &s.directory()));
    b.extend(fmp12::save::kv_raw(&[4], &s.hash()));
    if d.len() <= 1000 {
        b.extend(fmp12::write::encode(&fmp12::write::Item::KvLong {
            key: b"FILE".to_vec(),
            data: d,
        }));
    } else {
        b.extend([0x38, 4]);
        b.extend(b"FILE");
        b.push(0x80);
        b.extend(fmp12::save::kv_raw(&[0], &(d.len() as u32).to_be_bytes()));
        for (i, c) in d.chunks(1000).enumerate() {
            b.extend(fmp12::save::kv_raw(
                &fmp12::save::path_elem(i as u32 + 1),
                c,
            ));
        }
        b.push(0x40);
    }
    b.extend(fmp12::write::encode(&fmp12::write::Item::KvLong {
        key: b"FNAM".to_vec(),
        data: fnam,
    }));
    b.push(0x40);
    b
}

fn frame(op: u8, file: u32, stack: &[u8]) -> Vec<u8> {
    let mut b = vec![op, 0, 0, 0, 0, 0, 0, 1];
    b.extend(1u32.to_be_bytes());
    b.extend(file.to_be_bytes());
    b.extend(0u32.to_be_bytes());
    b.extend(stack);
    b
}

impl T {
    fn id(&self) -> u32 {
        self.host.files[0].id
    }

    fn tp(&self) -> Vec<u8> {
        fmp12::save::path_elem(self.table)
    }

    fn run(&self, s: &mut Session, op: u8, stack: &[u8]) -> Vec<u8> {
        perform(
            &self.host,
            s,
            "test-host",
            "t",
            &frame(op, self.id(), stack),
        )
    }

    /// A session logged in as Admin (the LOGIN of perform.rs's tests).
    fn session(&self) -> Session {
        self.session_as("Admin")
    }

    fn session_as(&self, account: &str) -> Session {
        let mut s = Session::new(SALT);
        let mut st = Push::default();
        st.raw(&[0; 12]).text("Test.fmp12").text("host").u16(8);
        let r = self.run(&mut s, 0x4E, &st.done());
        assert_eq!(r[r.len() - 2..], [0, 0]);
        let f = &self.host.files[0];
        let fv = f.store.lock().map_or(0, |st| st.file_value);
        let key = basecraft_server::auth::login_key(f.open_value, fv, &SALT);
        let protect = |text: &str| {
            let t = fmp12::save::encode_text(text);
            let ks = basecraft_server::auth::keystream(&key, &SALT, t.len());
            let mut b: Vec<u8> = t.iter().zip(ks).map(|(a, k)| a ^ k).collect();
            b.extend((t.len() as u32).to_be_bytes());
            b
        };
        let mut st = Push::default();
        st.raw(&protect(""))
            .raw(&protect("test123"))
            .raw(&protect(account));
        for t in [
            "10.0",
            "printer",
            "English",
            "fmnet:/host/Test.fmp12",
            "tester",
        ] {
            st.text(t);
        }
        st.u8(0).u32(1);
        assert_eq!(self.run(&mut s, 0x50, &st.done())[2], 1);
        s
    }

    /// `UPLOAD_BINARY` as FileMaker Pro sends it (containers.md §2).
    fn upload(&self, s: &mut Session, field: u32, folder: &str, stream: &[u8]) -> Vec<u8> {
        let mut st = Push::default();
        st.data(stream).raw(&[0; 16]).u16(0xffff).u8(0);
        st.key(&[self.tp()]).key(&[fmp12::save::path_elem(field)]);
        st.text(folder).raw(&[0; 16]);
        self.run(s, 0x58, &st.done())
    }

    fn stored(&self) -> std::collections::BTreeMap<u32, Stored> {
        let f = ok(fmp12::File::open(self.dir.join("Test.fmp12")));
        assert_eq!(f.unreached_leaves(), 0);
        ok(fmp12::containers::read(&f, self.table))
    }

    fn item_key(&self, id: u32) -> Vec<Vec<u8>> {
        vec![self.tp(), vec![31], vec![5], fmp12::save::path_elem(id)]
    }
}

/// Reply of `UPLOAD_BINARY`: the block, u32 0, the id as a key, u16 error.
fn uploaded(id: u8, err: u16) -> Vec<u8> {
    let mut b = done();
    b.extend([0, 0, 0, 0, 1, id, 2]);
    b.extend(err.to_be_bytes());
    b
}

#[test]
fn embedded_upload_dedupe_and_use_counts() {
    let t = setup("ctr-embed");
    let mut s = t.session();
    let small = png(300);
    assert_eq!(
        t.upload(&mut s, t.pic, "", &item("pic.png", &small)),
        uploaded(1, 0)
    );
    let big = png(3500);
    assert_eq!(
        t.upload(&mut s, t.pic, "", &item("big.png", &big)),
        uploaded(2, 0)
    );
    // The same content again: the id it has, one more use, error 4102.
    assert_eq!(
        t.upload(&mut s, t.pic, "", &item("pic.png", &small)),
        uploaded(1, ALREADY_STORED)
    );
    let st = t.stored();
    assert_eq!(st[&1].data(), small);
    assert_eq!(st[&1].name, "pic.png");
    assert_eq!(st[&1].uses, 2);
    assert_eq!(st[&2].data(), big);
    assert_eq!(st[&2].uses, 1);

    // `ADJUST_REFCOUNT`: the new count; at 0 the container goes.
    let adjust = |s: &mut Session, id: u32, d: i32| {
        let mut st = Push::default();
        st.key(&t.item_key(id)).u32(d as u32);
        t.run(s, 0x57, &st.done())
    };
    assert_eq!(adjust(&mut s, 1, -1), 1u32.to_be_bytes());
    assert_eq!(adjust(&mut s, 2, 1), 2u32.to_be_bytes());
    assert_eq!(adjust(&mut s, 1, -1), 0u32.to_be_bytes());
    let st = t.stored();
    assert_eq!(st.keys().copied().collect::<Vec<_>>(), [2]);
    // Ids are not reused.
    assert_eq!(
        t.upload(&mut s, t.pic, "", &item("pic.png", &small)),
        uploaded(3, 0)
    );

    // `VERIFY_CONTAINER`: 5 for a container stored inside the file.
    let mut st = Push::default();
    st.key(&[t.tp()]).key(&[vec![3]]).u8(0);
    assert_eq!(t.run(&mut s, 0x61, &st.done()), [0, 5]);
}

#[test]
fn streams_without_data_and_partial_downloads() {
    let t = setup("ctr-list");
    let mut s = t.session();
    let big = png(5000);
    assert_eq!(
        t.upload(&mut s, t.pic, "", &item("big.png", &big)),
        uploaded(1, 0)
    );
    // `DOWNLOAD_LIST` kind 1: the values the list names (key 2, key 18,
    // `FNAM`), not the data.
    let mut list = vec![0x80, 0x00, 0x02, 0x00, 0x12, 0x18, 0x04];
    list.extend(b"FNAM");
    list.push(0x40);
    let mut st = Push::default();
    st.data(&list)
        .raw(&[0; 16])
        .u16(0xffff)
        .u8(0)
        .key(&t.item_key(1))
        .u8(1);
    let r = t.run(&mut s, 0x5C, &st.done());
    let n = u32::from_be_bytes(ok(r[r.len() - 25..r.len() - 21].try_into()));
    let got = ok(basecraft_server::store::parse_stream(&[], &r[..n as usize]));
    let keys: Vec<String> = got
        .iter()
        .filter_map(|e| match fmp12::chunk::parse(&e.item).ok()?.first()? {
            fmp12::Chunk::Kv { key, .. } => Some(key.to_string()),
            fmp12::Chunk::KvLong { key, .. } => Some(String::from_utf8_lossy(key).into_owned()),
            _ => None,
        })
        .collect();
    assert_eq!(keys, ["2", "18", "FNAM"]);

    // `DOWNLOAD_WITH_LOCK` of the sliced `FILE` stream with a small
    // reply capacity: pieces that end between entries, the position sent
    // back in the next request, the last piece with a zero position.
    let mut key = t.item_key(1);
    key.push(b"FILE".to_vec());
    s.cap = 2500;
    let mut stream = Vec::new();
    let mut pos = [0u8; 18];
    let mut first = true;
    for _ in 0..10 {
        let mut st = Push::default();
        st.raw(&[0; 4]);
        if first {
            st.raw(&[0; 16]).u16(0xffff);
        } else {
            st.raw(&pos);
        }
        st.u8(0).key(&key);
        let r = t.run(&mut s, 0x5A, &st.done());
        assert_eq!(r[r.len() - 3..], [2, 0, 0]);
        let n = u32::from_be_bytes(ok(r[r.len() - 28..r.len() - 24].try_into())) as usize;
        assert!(r.len() <= s.cap);
        stream.extend_from_slice(&r[..n]);
        pos.copy_from_slice(&r[r.len() - 24..r.len() - 6]);
        first = false;
        if pos == [0; 18] {
            break;
        }
    }
    assert_eq!(pos, [0; 18]);
    let es = ok(basecraft_server::store::parse_stream(
        &[b"FILE".to_vec()],
        &stream,
    ));
    let (streams, _) = containers::streams(&es);
    assert_eq!(streams[b"FILE"], big);
}

#[test]
fn open_and_secure_storage() {
    let t = setup("ctr-ext");
    let mut s = t.session();
    let data = png(200);
    let doc = b"%PDF-1.4 test".to_vec();
    assert_eq!(
        t.upload(&mut s, t.open, "Contacts/PicOpen/", &item("pic.png", &data)),
        uploaded(1, 0)
    );
    assert_eq!(
        t.upload(&mut s, t.secure, "", &item("doc.pdf", &doc)),
        uploaded(2, 0)
    );
    // Open storage: the file as it is, in the hosting folder, the base
    // directory (`<file>/` by default) and the folder the client gave.
    let base = containers::hosting_dir(&t.dir.join("Test.fmp12")).join("Test");
    let on_disk = ok(std::fs::read(base.join("Contacts/PicOpen/pic.png")));
    assert_eq!(on_disk, data);
    let st = t.stored();
    let x = st[&1].external().unwrap_or_else(|| panic!("not external"));
    assert_eq!(
        (x.storage, x.path().as_deref()),
        (Storage::Open, Some("Contacts/PicOpen/pic.png"))
    );
    assert_eq!(x.size, data.len() as u64);
    assert!(st[&1].streams.contains_key(b"file"));
    // Secure storage: encrypted, under `Secure/`, readable with the key
    // the store keeps.
    let sec = &st[&2];
    let x = sec.external().unwrap_or_else(|| panic!("not external"));
    assert_eq!(
        x.storage,
        Storage::Secure {
            fewer_folders: true
        }
    );
    let path = base.join(
        sec.secure_path()
            .unwrap_or_else(|| panic!("no secure path")),
    );
    assert_eq!(
        sec.decrypt_secure(&ok(std::fs::read(&path))),
        Some(doc.clone())
    );

    // `VERIFY_CONTAINER`: 0 for data kept outside.
    let mut st = Push::default();
    st.key(&[t.tp()]).key(&[vec![1]]).u8(0);
    assert_eq!(t.run(&mut s, 0x61, &st.done()), [0, 0]);

    // `DOWNLOAD_FILE`: the file by folder (U+E000 after each component)
    // and name, from an offset, at most `max` octets.
    let get = |s: &mut Session, folder: &str, name: &str, from: u64, max: u32| {
        let mut st = Push::default();
        st.key(&[vec![1]])
            .key(&[t.tp()])
            .text("00")
            .text(name)
            .text(folder);
        st.u64(from).u32(0).u32(max);
        t.run(s, 0x5F, &st.done())
    };
    let mut want = data.clone();
    want.extend((data.len() as u32).to_be_bytes());
    want.extend([0, 0]);
    assert_eq!(
        get(
            &mut s,
            "Contacts\u{E000}PicOpen\u{E000}",
            "pic.png",
            0,
            0x0f_fffa
        ),
        want
    );
    let r = get(&mut s, "Contacts\u{E000}PicOpen\u{E000}", "pic.png", 8, 10);
    assert_eq!(r[..10], data[8..18]);
    // A folder that leaves the base directory is refused.
    assert_eq!(
        get(&mut s, "..\u{E000}..\u{E000}", "Test.fmp12", 0, 100),
        [0, 3]
    );

    // A different file of the same name: `<stem>_1.<ext>`, the container
    // keeps its own name (containers.md §2).
    let other = png(300);
    assert_eq!(
        t.upload(
            &mut s,
            t.open,
            "Contacts/PicOpen/",
            &item("pic.png", &other)
        ),
        uploaded(3, 0)
    );
    assert_eq!(
        ok(std::fs::read(base.join("Contacts/PicOpen/pic_1.png"))),
        other
    );
    let st = t.stored();
    let x = st[&3].external().unwrap_or_else(|| panic!("not external"));
    assert_eq!(x.path().as_deref(), Some("Contacts/PicOpen/pic_1.png"));
    assert_eq!(st[&3].name, "pic.png");

    // Unused (use count 0): the file outside goes with the container, and
    // the secure-storage folders it leaves empty (containers.md §5).
    let adjust = |s: &mut Session, id: u32, d: i32| {
        let mut st = Push::default();
        st.key(&t.item_key(id)).u32(d as u32);
        t.run(s, 0x57, &st.done())
    };
    assert_eq!(adjust(&mut s, 1, -1), 0u32.to_be_bytes());
    assert!(!base.join("Contacts/PicOpen/pic.png").exists());
    assert!(base.join("Contacts/PicOpen/pic_1.png").exists());
    assert_eq!(adjust(&mut s, 2, -1), 0u32.to_be_bytes());
    assert!(!path.exists());
    assert!(!base.join("Secure").exists());
    assert_eq!(t.stored().keys().copied().collect::<Vec<_>>(), [3]);
}

/// The data of a container that only a field without access uses stays on
/// the host, inside the file and outside it; the record keeps its id, which
/// the client needs for the use counts (docs/admin/security.md §2.10).
#[test]
fn containers_without_access_stay_on_the_host() {
    use basecraft_server::store::Upload;
    use fmp12::write::{Entry, Item, encode};
    let t = setup("ctr-rights");
    let mut a = t.session();
    let (inside, outside) = (png(300), png(200));
    t.upload(&mut a, t.pic, "", &item("in.png", &inside));
    t.upload(
        &mut a,
        t.open,
        "Contacts/PicOpen/",
        &item("out.png", &outside),
    );
    let record = |field: u32| vec![t.tp(), vec![5], vec![1], fmp12::save::path_elem(field)];
    {
        let mut st = ok(t.host.files[0].store.lock());
        for (field, value) in [(t.pic, "1\u{E000}"), (t.open, "2\u{E000}")] {
            let path = record(field);
            let value = Item::Kv {
                key: 1,
                data: fmp12::save::encode_text(value),
            };
            let items = [vec![0x80], encode(&value)];
            let es = items.map(|item| Entry {
                path: path.clone(),
                item,
            });
            ok(st.upload(&path, Upload::Replace(es.to_vec())));
        }
        for s in st.security.sets.iter_mut().filter(|s| s.name == "No city") {
            for a in s.tables.values_mut() {
                a.fields.insert(t.pic, fmp12::security::NO_ACCESS);
                a.fields.insert(t.open, fmp12::security::NO_ACCESS);
            }
        }
    }
    let mut n = t.session_as("nocity");
    let get = |s: &mut Session, key: &[Vec<u8>]| {
        let mut st = Push::default();
        st.raw(&[0; 20]).u16(0xffff).u8(0).key(key);
        t.run(s, 0x5A, &st.done())
    };
    let file = |s: &mut Session, id: u8, name: &str| {
        let mut st = Push::default();
        st.key(&[vec![id]]).key(&[t.tp()]).text("00").text(name);
        st.text("Contacts\u{E000}PicOpen\u{E000}").u64(0);
        t.run(s, 0x5F, &st.u32(0).u32(0x0f_fffa).done())
    };
    let has = |r: &[u8], d: &[u8]| r.windows(d.len()).any(|w| w == d);
    let data = [&t.item_key(1)[..], &[b"FILE".to_vec()]].concat();
    let table = [t.tp()];
    for k in [&data[..], &t.item_key(1), &table] {
        assert!(has(&get(&mut a, k), &inside));
        assert!(!has(&get(&mut n, k), &inside));
    }
    assert_eq!(get(&mut n, &record(t.pic)), get(&mut a, &record(t.pic)));
    assert!(has(&file(&mut a, 2, "out.png"), &outside));
    // Neither by its container's id, nor under another's, nor by another
    // spelling of its name.
    let free = item("free.png", &png(90));
    t.upload(&mut a, t.open, "Contacts/PicOpen/", &free);
    assert!(has(&file(&mut n, 3, "free.png"), &png(90)));
    for (id, name) in [(2, "out.png"), (3, "out.png"), (3, "OUT.png")] {
        assert_eq!(file(&mut n, id, name), [0, 9], "{id} {name}");
    }
}

#[test]
fn safe_join_refuses_escapes() {
    let b = std::path::Path::new("base");
    assert!(containers::safe_join(b, "a/b/c.png").is_some());
    for bad in ["../x", "a/../../x", "C:/x", "a\\..\\x"] {
        assert_eq!(containers::safe_join(b, bad), None, "{bad}");
    }
}

/// What FileMaker Pro sends in `UPLOAD_BINARY` once the data went over
/// HTTPS (containers.md §6): an empty `FILE` stream and the node `[32]`
/// naming it, with the upload folder at key 130.
fn item_uploaded(name: &str, folder: &str) -> Vec<u8> {
    let mut s = Stored::new(name, Vec::new());
    s.streams.retain(|t, _| t == b"FNAM");
    s.streams.insert(*b"FILE", Vec::new());
    let mut b = vec![0x80];
    b.extend(fmp12::save::kv_raw(&[2], &s.directory()));
    b.extend(fmp12::save::kv_raw(&[4], &s.hash()));
    b.extend([0x20, 0x20, 0x80, 0x18, 4]);
    b.extend(b"FILE");
    b.extend(fmp12::save::kv_raw(
        &[130],
        &fmp12::save::encode_text(folder),
    ));
    b.extend([0x40, 0x18, 4]);
    b.extend(b"FILE");
    b.extend(fmp12::write::encode(&fmp12::write::Item::KvLong {
        key: b"FNAM".to_vec(),
        data: s.streams[b"FNAM"].clone(),
    }));
    b.push(0x40);
    b
}

/// Reads one HTTP reply: status line and headers, then the body.
fn http_reply(r: &mut impl std::io::BufRead) -> (String, String) {
    let mut head = String::new();
    loop {
        let mut l = String::new();
        ok(r.read_line(&mut l));
        if l == "\r\n" || l.is_empty() {
            break;
        }
        head.push_str(&l);
    }
    let len = head
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length: "))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    let mut body = vec![0; len];
    ok(r.read_exact(&mut body));
    (head, String::from_utf8_lossy(&body).into_owned())
}

/// `/fmws` lists the session's own files, serves a session only to the
/// address it was opened from, and gives up on a client that tries keys.
#[test]
fn session_keys_over_https() {
    use std::io::{BufReader, Write};
    let t = setup("ctr-keys");
    ok(std::fs::copy(
        t.dir.join("Test.fmp12"),
        t.dir.join("Zoo.fmp12"),
    ));
    for all in [false, true] {
        let mut host = ok(Host::open_dir(&t.dir, || 0x8786_5d2f));
        host.list_all_files = all;
        assert_eq!(host.files.len(), 2);
        let host = Arc::new(host);
        let mut config = basecraft_server::Config::new("test-host".into(), host);
        // Sessions 7 and 8, logged in to Test only; 8 from elsewhere.
        if let Ok(l) = config.live.get_mut() {
            l.extend([7, 8].map(|id| (id, Arc::new(std::sync::Mutex::new(t.session())))));
        }
        if let Ok(a) = config.addresses.get_mut() {
            a.insert(7, std::net::Ipv4Addr::LOCALHOST.into());
            a.insert(8, std::net::Ipv4Addr::new(192, 0, 2, 7).into());
        }
        let l = ok(std::net::TcpListener::bind("127.0.0.1:0"));
        let addr = ok(l.local_addr());
        let (cert, _) = ok(basecraft_server::tls::self_signed(vec!["localhost".into()]));
        std::thread::spawn(move || {
            basecraft_server::http::serve(l, Arc::new(cert), Arc::new(config))
        });
        let mut w = ok(std::net::TcpStream::connect(addr));
        ok(w.set_read_timeout(Some(std::time::Duration::from_secs(10))));
        let mut r = BufReader::new(ok(w.try_clone()));
        let mut list = |id: u64| {
            ok(write!(
                w,
                "GET /fmws HTTP/1.1\r\nX-FMS-Command: getfilelist\r\nX-FMS-Session-Key: {}\r\n\r\n",
                id << 32 | 1
            ));
            http_reply(&mut r)
        };
        let (_, body) = list(7);
        assert!(body.contains("MainDB/Test.fmp12"), "{body}");
        assert_eq!(body.contains("MainDB/Zoo.fmp12"), all, "{body}");
        for id in [8, 99, 100, 101, 102] {
            assert!(list(id).0.starts_with("HTTP/1.1 403"), "{id}");
        }
        // The fifth refusal closed the connection.
        assert_eq!(ok(std::io::Read::read(&mut r, &mut [0])), 0);
    }
}

#[test]
fn large_data_over_https() {
    use std::io::{BufReader, Write};
    let t = setup("ctr-https");
    let mut s = t.session();
    let mut config = basecraft_server::Config::new("test-host".into(), t.host.clone());
    // A live session with connection id 7: session key 7 << 32 | 1.
    let key = (7u64 << 32 | 1).to_string();
    // Connection id 9 is live too, and logged in to nothing.
    if let Ok(l) = config.live.get_mut() {
        l.insert(7, Arc::new(std::sync::Mutex::new(t.session())));
        l.insert(9, Arc::new(std::sync::Mutex::new(Session::new(SALT))));
    }
    if let Ok(a) = config.addresses.get_mut() {
        a.extend([7, 9].map(|id| (id, std::net::Ipv4Addr::LOCALHOST.into())));
    }
    s.conn = Some(7);
    let config = Arc::new(config);
    let l = ok(std::net::TcpListener::bind("127.0.0.1:0"));
    let addr = ok(l.local_addr());
    let (cert, _) = ok(basecraft_server::tls::self_signed(vec!["localhost".into()]));
    std::thread::spawn(move || basecraft_server::http::serve(l, Arc::new(cert), config));
    let sock = ok(std::net::TcpStream::connect(addr));
    let mut w = ok(sock.try_clone());
    let mut r = BufReader::new(sock);

    // An unknown session key is refused.
    ok(w.write_all(
        b"GET /fmws HTTP/1.1
X-FMS-Command: getfilelist
X-FMS-Session-Key: 99

",
    ));
    assert!(http_reply(&mut r).0.starts_with("HTTP/1.1 403"));
    // So is a session without a login.
    let nobody = (9u64 << 32 | 1).to_string();
    for (method, path, command) in [
        ("GET", "/fmws".to_string(), "getfilelist"),
        (
            "PUT",
            format!("/fmws/MainDB/UploadTemp_FMS/{nobody}/x"),
            "upload",
        ),
    ] {
        ok(write!(
            w,
            "{method} {path} HTTP/1.1\r\nX-FMS-Command: {command}\r\nX-FMS-Session-Key: {nobody}\r\nContent-Length: 1\r\n\r\nx"
        ));
        assert!(
            http_reply(&mut r).0.starts_with("HTTP/1.1 403"),
            "{command}"
        );
    }
    assert!(!t.dir.join("UploadTemp_FMS").join(&nobody).exists());
    // The folders, then where to upload for the file.
    ok(write!(
        w,
        "GET /fmws HTTP/1.1
X-FMS-Command: getfilelist
X-FMS-Session-Key: {key}

"
    ));
    let (h, body) = http_reply(&mut r);
    assert!(h.contains("X-FMS-Result: 0"));
    assert!(body.contains("\"uri\" : \"MainDB/Test.fmp12\""));
    ok(write!(
        w,
        "GET /fmws/MainDB/Test.fmp12 HTTP/1.1
X-FMS-Command: getdatabaseuploadinfo
X-FMS-Session-Key: {key}

"
    ));
    let folder = format!("MainDB/UploadTemp_FMS/{key}/RC_Data_FMS/Test/");
    assert!(
        http_reply(&mut r)
            .1
            .contains(&format!("\"rc-upload-uri\" : \"{folder}\""))
    );
    // Another session's folder is refused; the own one is written.
    let big = png(2_500_000);
    let put = |k: &str| {
        format!(
            "PUT /fmws/{}big.png HTTP/1.1
X-FMS-Command: upload
X-FMS-Session-Key: {key}
X-FMS-Rename: FILE
Content-Length: {}
Expect: 100-continue

",
            folder.replace(&key, k),
            big.len()
        )
    };
    for (k, status) in [("123", "HTTP/1.1 403"), (key.as_str(), "HTTP/1.1 200")] {
        ok(w.write_all(put(k).as_bytes()));
        assert!(http_reply(&mut r).0.starts_with("HTTP/1.1 100"));
        ok(w.write_all(&big));
        assert!(http_reply(&mut r).0.starts_with(status));
    }

    // Another session cannot name it.
    s.conn = Some(8);
    let r8 = t.upload(&mut s, t.pic, "", &item_uploaded("big.png", &folder));
    assert_ne!(r8[r8.len() - 2..], [0, 0]);
    s.conn = Some(7);

    // `UPLOAD_BINARY` names the uploaded file: the host stores it inside
    // the file (sliced) and removes the upload.
    assert_eq!(
        t.upload(&mut s, t.pic, "", &item_uploaded("big.png", &folder)),
        uploaded(1, 0)
    );
    let st = t.stored();
    assert_eq!(st[&1].data(), big);
    assert_eq!(st[&1].name, "big.png");
    let up = t.dir.join("UploadTemp_FMS").join(&key);
    assert!(up.join("RC_Data_FMS/Test").is_dir());
    assert!(!up.join("RC_Data_FMS/Test/FILE").exists());
    // An upload folder outside UploadTemp_FMS is refused.
    let r = t.upload(&mut s, t.pic, "", &item_uploaded("big.png", "MainDB/../"));
    assert_ne!(r[r.len() - 2..], [0, 0]);

    // Uploads never named: they go when their session ends (connection 7
    // here, not connection 8's), and all of them when the host starts.
    let left = up.join("RC_Data_FMS/Test/FILE");
    let other = t
        .dir
        .join("UploadTemp_FMS")
        .join((8u64 << 32 | 1).to_string());
    ok(std::fs::write(&left, b"left"));
    ok(std::fs::create_dir_all(&other));
    let mut ended = Session::new(SALT);
    ended.conn = Some(7);
    ended.close(&t.host);
    assert!(!up.exists());
    assert!(other.exists());
    ok(Host::open_dir(&t.dir, || 1));
    assert!(!t.dir.join("UploadTemp_FMS").exists());
}
