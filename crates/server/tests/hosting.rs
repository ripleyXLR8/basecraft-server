//! A loopback client replays FileMaker Pro's open → edit → commit sequence
//! (docs/protocol/commands.md §2) against a hosted test file.

mod common;

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use basecraft_server::stack::{Pop, Push};
use basecraft_server::{Config, auth, fm, hosting::Host, serve};
use basecraft_wire::giop::{self, RequestHeader};
use basecraft_wire::{Decoder, Encoder};

fn ok<T, E: std::fmt::Display>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| panic!("{e}"))
}

struct Client {
    s: TcpStream,
    id: u32,
    conn: u32,
    salt: [u8; 16],
    /// The data of each `Notify` the host sent (notifications.md).
    notified: Vec<Vec<u8>>,
    /// The host's LocateRequest / Notify request ids, in order.
    host_ids: Vec<u32>,
    /// Sends no `BI_DIR_IIOP` context: takes no call from the host.
    one_way: bool,
}

impl Client {
    fn call(&mut self, op: &str, body: &[u8]) -> Vec<u8> {
        let two_way = giop::ServiceContext {
            id: 5,
            data: vec![1, 0, 0, 0, 0, 0, 0, 0],
        };
        let first = self.id == 2 && !self.one_way;
        let h = RequestHeader {
            request_id: self.id,
            response_expected: true,
            object_key: fm::OBJECT_KEY.to_vec(),
            operation: op.into(),
            service_contexts: first.then_some(two_way).into_iter().collect(),
        };
        self.id += 2;
        ok(self.s.write_all(&giop::encode_request(2, true, &h, body)));
        let m = self.next_reply();
        let (r, d) = ok(giop::parse_reply(&m));
        assert_eq!(r.reply_status, 0, "{op}");
        m.data[d.position()..].to_vec()
    }

    /// Reads up to the next Reply, answering the host's own calls on the
    /// way as FileMaker Pro does.
    fn next_reply(&mut self) -> giop::Message {
        loop {
            if let Some(m) = self.read_one() {
                return m;
            }
        }
    }

    /// Waits for the next `Notify` from the host; returns its data.
    fn wait_notify(&mut self) -> Vec<u8> {
        let n = self.notified.len();
        while self.notified.len() == n {
            assert!(self.read_one().is_none(), "a reply nobody asked for");
        }
        self.notified[n].clone()
    }

    /// One message: a Reply is returned, the host's calls are answered.
    fn read_one(&mut self) -> Option<giop::Message> {
        let m = ok(giop::read_message(&mut self.s, 1 << 22)).unwrap_or_else(|| panic!("closed"));
        match m.header.msg_type {
            giop::MsgType::Reply => return Some(m),
            giop::MsgType::LocateRequest => {
                let (id, _) = ok(giop::parse_locate_request(&m));
                self.host_ids.push(id);
                let r = giop::encode_locate_reply(2, id, giop::LOCATE_OBJECT_HERE);
                ok(self.s.write_all(&r));
            }
            giop::MsgType::Request => {
                let (h, mut d) = ok(giop::parse_request(&m));
                assert_eq!(h.operation, "Notify");
                self.host_ids.push(h.request_id);
                assert_eq!(ok(d.ulong()), self.conn);
                ok(d.string());
                self.notified.push(ok(d.octets()).to_vec());
                let mut e = Encoder::new(true);
                e.octets(&[0xFE, 0x00]);
                let r = giop::encode_reply(2, h.request_id, 0, &e.into_bytes());
                ok(self.s.write_all(&r));
            }
            t => panic!("unexpected {t:?}"),
        }
        None
    }

    fn connect(addr: std::net::SocketAddr) -> Client {
        Client::connect_as(addr, false)
    }

    fn connect_as(addr: std::net::SocketAddr, one_way: bool) -> Client {
        let s = ok(TcpStream::connect(addr));
        ok(s.set_read_timeout(Some(Duration::from_secs(10))));
        let mut c = Client {
            s,
            id: 2,
            conn: 0,
            salt: [0; 16],
            notified: Vec::new(),
            host_ids: Vec::new(),
            one_way,
        };
        let body = include_str!("vectors/net02_v1_connect_body.hex");
        let hex: String = body
            .lines()
            .filter(|l| !l.starts_with('#'))
            .flat_map(|l| l.split_whitespace().skip(1))
            .collect();
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| ok(u8::from_str_radix(&hex[i..i + 2], 16)))
            .collect();
        let r = c.call("Connect", &bytes);
        // The reply body starts 8-aligned in the message: decode from 0.
        let mut d = Decoder::new(&r, 0, true);
        c.conn = ok(d.ulong());
        c.salt.copy_from_slice(&ok(d.octets())[..16]);
        c
    }

    /// One command; returns the reply stack. Nothing is in the back channel.
    fn perform(&mut self, op: u8, file: u32, stack: &[u8]) -> Vec<u8> {
        let (reply, back) = self.perform_back(op, file, stack);
        assert_eq!(back, [0xFE, 0x00]);
        reply
    }

    /// One command; returns the reply stack and the back channel.
    fn perform_back(&mut self, op: u8, file: u32, stack: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut cmd = vec![op, 0, 0, 0, 0, 0, 0, 1];
        cmd.extend(1u32.to_be_bytes());
        cmd.extend(file.to_be_bytes());
        cmd.extend(0u32.to_be_bytes());
        cmd.extend(stack);
        let mut e = Encoder::new(true);
        e.ulong(self.conn);
        e.string("");
        e.ulong(1 << 20);
        e.octets(&cmd);
        let r = self.call("Perform", &e.into_bytes());
        let mut d = Decoder::new(&r, 0, true);
        let reply = ok(d.octets()).to_vec();
        (reply, ok(d.octets()).to_vec())
    }

    fn protect(&self, text: &str, key: &[u8]) -> Vec<u8> {
        let t = fmp12::save::encode_text(text);
        let ks = auth::keystream(key, &self.salt, t.len());
        let mut b: Vec<u8> = t.iter().zip(ks).map(|(a, k)| a ^ k).collect();
        b.extend((t.len() as u32).to_be_bytes());
        b
    }
}

fn error(r: &[u8]) -> u16 {
    u16::from_be_bytes([r[r.len() - 2], r[r.len() - 1]])
}

/// OPEN_FILE then LOGIN as Admin, with `user` as the client's user name;
/// returns the file id.
fn open_login(c: &mut Client, user: &str) -> u32 {
    let (file, r) = open_as(c, user, "Admin");
    assert_eq!(r, [0, 9, 1, 2, 2, 0, 0]);
    file
}

/// OPEN_FILE then LOGIN as `account` (password test123); the file id and
/// the LOGIN reply.
fn open_as(c: &mut Client, user: &str, account: &str) -> (u32, Vec<u8>) {
    open_as_pw(c, user, account, "test123")
}

/// [`open_as`] with `password`.
fn open_as_pw(c: &mut Client, user: &str, account: &str, password: &str) -> (u32, Vec<u8>) {
    // Open: the file id and the LOGIN value.
    let mut st = Push::default();
    st.raw(&[0; 12]).text("Test.fmp12").text("127.0.0.1").u16(8);
    let r = c.perform(0x4E, 0, &st.done());
    let mut p = Pop::new(&r);
    assert_eq!(p.u16(), Some(0));
    assert_eq!(p.text().as_deref(), Some("test-host"));
    let open_value = p.u32().unwrap_or_default();
    p.u8();
    let file = p.u32().unwrap_or_default();

    // File information: `[2]` key 254 is the file's LOGIN value.
    let mut st = Push::default();
    st.raw(&[0; 20]).raw(&[0xff, 0xff, 0]).key(&[vec![2]]);
    let r = c.perform(0x5A, file, &st.done());
    assert_eq!(error(&r), 0);
    let mut p = Pop::new(&r);
    p.raw(24);
    let stream = p.text_raw().unwrap_or_default();
    let es = ok(basecraft_server::store::parse_stream(&[vec![2]], stream));
    let fv = es
        .iter()
        .filter(|e| e.path.len() == 1)
        .find_map(|e| match fmp12::chunk::parse(&e.item).ok()?.first() {
            Some(fmp12::Chunk::Kv { key: 254, data }) => {
                Some(u32::from_be_bytes((*data).try_into().ok()?))
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("no file value"));

    // LOGIN with the per-file key.
    let key = auth::login_key(open_value, fv, &c.salt);
    let mut st = Push::default();
    st.raw(&c.protect("", &key))
        .raw(&c.protect(password, &key))
        .raw(&c.protect(account, &key));
    for t in ["10.0", "printer", "English", "fmnet:/127.0.0.1/Test", user] {
        st.text(t);
    }
    st.u8(0).u32(file);
    let r = c.perform(0x50, file, &st.done());
    (file, r)
}

fn tickle(c: &Client) -> Vec<u8> {
    let mut e = Encoder::new(true);
    e.ulong(c.conn);
    e.ulong(1);
    e.raw(fm::CFM);
    e.raw(&[10, 0, 0, 0]);
    e.raw(&[0, 0, 0, 1, 0, 0, 0, 0x3d, 0, 0]);
    e.into_bytes()
}

/// SEC-01 session timeout: at its next `Tickle`, an idle client whose
/// privilege set has "Disconnect user from server when idle" gets a
/// CloseConnection and its TCP connection is closed; [Full Access] stays.
#[test]
fn idle_clients_disconnected() {
    let (dir, _) = common::build("sec01-idle");
    let host = ok(Host::open_dir(&dir, basecraft_server::random_u64));
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let addr = ok(l.local_addr());
    let mut config = Config::new("test-host".into(), Arc::new(host));
    config.client_idle = Some(Duration::from_millis(300));
    let config = Arc::new(config);
    std::thread::spawn(move || serve(l, config));

    let mut admin = Client::connect(addr);
    open_login(&mut admin, "a");
    let mut idle = Client::connect(addr);
    assert_eq!(open_as(&mut idle, "b", "idle").1[..3], [0, 9, 1]);
    // Busy: both stay (`call` checks the reply has no exception).
    for c in [&mut admin, &mut idle] {
        let b = tickle(c);
        c.call("Tickle", &b);
    }
    std::thread::sleep(Duration::from_millis(500));
    let b = tickle(&admin);
    admin.call("Tickle", &b);
    let b = tickle(&idle);
    let h = RequestHeader {
        request_id: idle.id,
        response_expected: true,
        object_key: fm::OBJECT_KEY.to_vec(),
        operation: "Tickle".into(),
        service_contexts: vec![],
    };
    ok(idle.s.write_all(&giop::encode_request(2, true, &h, &b)));
    let m = ok(giop::read_message(&mut idle.s, 1 << 20)).unwrap_or_else(|| panic!("closed"));
    assert_eq!(m.header.msg_type, giop::MsgType::CloseConnection);
    assert!(matches!(
        giop::read_message(&mut idle.s, 1 << 20),
        Ok(None) | Err(_)
    ));
    // Its session is gone: Admin's goes on.
    let b = tickle(&admin);
    admin.call("Tickle", &b);
}

#[test]
fn open_edit_commit_over_loopback() {
    let (dir, fx) = common::build("loopback");
    let host = ok(Host::open_dir(&dir, basecraft_server::random_u64));
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let addr = ok(l.local_addr());
    let config = Arc::new(Config::new("test-host".into(), Arc::new(host)));
    std::thread::spawn(move || serve(l, config));
    let mut c = Client::connect(addr);

    // List the files with the host-level key.
    let mut st = Push::default();
    st.raw(&[0; 16]).u32(0).u16(0xffff).raw(&[0; 3]);
    st.raw(&c.protect("fmapp", &auth::HOST_KEY))
        .raw(&c.protect("test123", &auth::HOST_KEY))
        .raw(&c.protect("Admin", &auth::HOST_KEY))
        .text("fmapp")
        .u16(0)
        .u16(8);
    let r = c.perform(0x4D, 0, &st.done());
    assert_eq!(error(&r), 0);

    let file = open_login(&mut c, "tester");

    // Edit record 3: lock, upload, commit, transaction info.
    let tp = fmp12::save::path_elem(fx.table);
    let rec = vec![tp.clone(), vec![5], vec![3]];
    let mut st = Push::default();
    st.u64(1)
        .u32(u32::MAX)
        .u8(1)
        .key(&rec)
        .u32(file)
        .u32(file)
        .u32(1)
        .u16(9);
    assert_eq!(c.perform(0x3C, file, &st.done()), [1, 0, 2, 0, 0]);
    let kv = |f: u32, v: &str| {
        fmp12::write::encode(&fmp12::write::Item::Kv {
            key: f,
            data: fmp12::save::encode_text(v),
        })
    };
    let mut b = vec![0x20, 0x03, 0x80];
    b.extend(kv(fx.id, "3"));
    b.extend(kv(fx.name, "Alan"));
    b.extend(kv(fx.city, "Manchester"));
    b.extend([0x40, 0x40]);
    let mut st = Push::default();
    st.data(&b)
        .raw(&[0; 16])
        .u16(0xffff)
        .u32(0x82)
        .key(&[tp.clone(), vec![5]]);
    let done = [&[0; 20][..], &[0xff, 0xff, 0]].concat();
    assert_eq!(c.perform(0x0E, file, &st.done()), done);
    let mut b = vec![
        0x80, 0x28, tp[0], tp[1], 0x80, 0x20, 0x05, 0x80, 0x20, 0x03, 0x80,
    ];
    b.extend(
        basecraft_server::store::id_set_entries(&[], &[fx.city].into())
            .into_iter()
            .flat_map(|e| e.item)
            .collect::<Vec<u8>>(),
    );
    b.extend([0x40, 0x40, 0x40, 0x40]);
    let mut st = Push::default();
    st.data(&b).raw(&[0; 16]).u16(0xffff).u16(1).u32(1);
    assert_eq!(c.perform(0x46, file, &st.done()), done);
    let mut st = Push::default();
    st.u32(file).u32(1).u32(1);
    assert_eq!(c.perform(0x67, file, &st.done()), [0, 0, 0, 0x15]);

    // The new value is served back, and is on disk.
    let mut st = Push::default();
    st.raw(&[0; 20]).raw(&[0xff, 0xff, 0]).key(&rec);
    let r = c.perform(0x5A, file, &st.done());
    let m = fmp12::save::encode_text("Manchester");
    assert!(r.windows(m.len()).any(|w| w == m));
    let f = ok(fmp12::File::open(dir.join("Test.fmp12")));
    let tables = ok(fmp12::schema::tables(&f));
    let t = tables
        .iter()
        .find(|t| t.id == fx.table)
        .unwrap_or_else(|| panic!());
    assert_eq!(
        ok(fmp12::schema::records(&f, t))[&3][&fx.city],
        "Manchester"
    );

    // A find on the new value (docs/protocol/find.md): City starts with
    // "manchester", a word range of City's index; the reply is node [3].
    let k = fmstore::index::index_key(
        "Manchester",
        fmstore::index::Lang::English,
        fmstore::index::Sub::Words,
    )
    .unwrap_or_default()
    .remove(0)
    .key;
    let key = |c: &[u8]| [&[c.len() as u8 + 1, c.len() as u8][..], c].concat();
    let mut finder = vec![2, 0, 1];
    finder.extend(key(&tp));
    finder.extend(key(&fmp12::save::path_elem(fx.city)));
    finder.extend([0, 1]);
    finder.extend(key(&k));
    finder.extend(key(&[&k[..], &[0xff, 0xfe]].concat()));
    let kv = |key: u32, data: Vec<u8>| fmp12::write::encode(&fmp12::write::Item::Kv { key, data });
    let mut b = vec![0x80, 0x20, 0x01, 0x80, 0x20, 0x01, 0x80];
    b.extend(kv(0, vec![0x0A]));
    b.extend(kv(1, vec![1, 2, 1, 1]));
    b.extend(kv(2, vec![1, 3, 1, 2]));
    b.extend(kv(5, key(&tp)[1..].to_vec()));
    b.extend([0x40, 0x40, 0x20, 0x02, 0x80, 0x20, 0x01, 0x80]);
    b.extend(kv(1, finder));
    b.extend([0x40, 0x40, 0x40]);
    let mut st = Push::default();
    st.data(&b).raw(&[0; 16]).u16(0xffff).u8(0);
    let r = c.perform(0x56, file, &st.done());
    assert_eq!(r[..6], [0x80, 0x20, 0x02, 0x80, 0x00, 0x03]);
    assert_eq!(error(&r), 0);
    let _ = std::fs::remove_dir_all(dir);
}

/// `LOCK` of a record, as FileMaker Pro sends it at the first keystroke.
fn lock(c: &mut Client, file: u32, rec: &[Vec<u8>]) -> Vec<u8> {
    let mut st = Push::default();
    st.u64(1)
        .u32(u32::MAX)
        .u8(1)
        .key(rec)
        .u32(file)
        .u32(file)
        .u32(1)
        .u16(9);
    c.perform(0x3C, file, &st.done())
}

/// Two FileMaker Pro sessions on one file (docs/protocol/notifications.md):
/// record in use, a change pushed to the other session, then a session
/// resumed on a new TCP connection.
#[test]
fn two_clients_lock_notify_resume() {
    let (dir, fx) = common::build("two");
    let host = ok(Host::open_dir(&dir, basecraft_server::random_u64));
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let addr = ok(l.local_addr());
    let config = Arc::new(Config::new("test-host".into(), Arc::new(host)));
    std::thread::spawn(move || serve(l, config));
    let mut a = Client::connect(addr);
    let file = open_login(&mut a, "alice");
    let mut b = Client::connect(addr);
    assert_eq!(open_login(&mut b, ""), file);

    // B watches the file (`REQUEST_NOTIFICATION` as captured, id -3).
    let mut st = Push::default();
    st.u32(u32::MAX)
        .u32(1)
        .u32(0)
        .u8(file as u8)
        .u32(0xffff_fffd);
    assert_eq!(b.perform(0x3F, file, &st.done()), [0, 0]);

    // A edits record 2; B is told who holds it.
    let tp = fmp12::save::path_elem(fx.table);
    let rec = vec![tp.clone(), vec![5], vec![2]];
    assert_eq!(lock(&mut a, file, &rec)[..2], [1, 0]);
    let mut busy = Push::default();
    busy.u8(0).text("alice (Admin)").u16(8003);
    assert_eq!(lock(&mut b, file, &rec), busy.done());

    // A commits: B receives one Notify naming the record, A none.
    let kv = |f: u32, v: &str| {
        fmp12::write::encode(&fmp12::write::Item::Kv {
            key: f,
            data: fmp12::save::encode_text(v),
        })
    };
    let mut d = vec![0x20, 0x02, 0x80];
    d.extend(kv(fx.id, "2"));
    d.extend(kv(fx.name, "Grace"));
    d.extend(kv(fx.city, "York"));
    d.extend([0x40, 0x40]);
    let mut st = Push::default();
    st.data(&d)
        .raw(&[0; 16])
        .u16(0xffff)
        .u32(0x82)
        .key(&[tp.clone(), vec![5]]);
    a.perform(0x0E, file, &st.done());
    let mut d = vec![
        0x80, 0x28, tp[0], tp[1], 0x80, 0x20, 0x05, 0x80, 0x20, 0x02, 0x80,
    ];
    d.extend(
        basecraft_server::store::id_set_entries(&[], &[fx.city].into())
            .into_iter()
            .flat_map(|e| e.item)
            .collect::<Vec<u8>>(),
    );
    d.extend([0x40, 0x40, 0x40, 0x40]);
    let mut st = Push::default();
    st.data(&d).raw(&[0; 16]).u16(0xffff).u16(1).u32(1);
    a.perform(0x46, file, &st.done());
    let msg = basecraft_server::notify::message(0x201, 1, -3, &rec);
    assert_eq!(b.wait_notify(), [&[0xff, 0x00][..], &msg].concat());
    // First a LocateRequest, then the Notify: odd ids from 3.
    assert_eq!(b.host_ids, [3, 5]);
    assert_eq!(lock(&mut b, file, &rec)[..2], [1, 0]);
    assert!(a.notified.is_empty());

    // B's TCP connection drops; FileMaker Pro carries on with the same
    // connection id on a new one. The session (login) is still there and
    // the drop released B's lock.
    let (conn, salt) = (b.conn, b.salt);
    drop(b);
    // Let the host notice the drop (FileMaker Pro comes back much later).
    std::thread::sleep(Duration::from_millis(300));
    let s = ok(TcpStream::connect(addr));
    ok(s.set_read_timeout(Some(Duration::from_secs(10))));
    let mut b = Client {
        s,
        id: 2,
        conn,
        salt,
        notified: Vec::new(),
        host_ids: Vec::new(),
        one_way: false,
    };
    let mut st = Push::default();
    st.raw(&[0; 20]).raw(&[0xff, 0xff, 0]).key(&rec);
    let r = b.perform(0x5A, file, &st.done());
    let york = fmp12::save::encode_text("York");
    assert!(r.windows(york.len()).any(|w| w == york));

    // A request for A's live session on an extra TCP connection, as
    // FileMaker Pro sends one while another is in progress (find.md §8):
    // served with A's login; closing that connection leaves A's session.
    let s = ok(TcpStream::connect(addr));
    ok(s.set_read_timeout(Some(Duration::from_secs(10))));
    let mut extra = Client {
        s,
        id: 2,
        conn: a.conn,
        salt: a.salt,
        notified: Vec::new(),
        host_ids: Vec::new(),
        one_way: false,
    };
    let mut st = Push::default();
    st.raw(&[0; 20]).raw(&[0xff, 0xff, 0]).key(&rec);
    let r = extra.perform(0x5A, file, &st.done());
    assert!(r.windows(york.len()).any(|w| w == york));
    drop(extra);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(lock(&mut a, file, &rec)[..2], [1, 0]);
    let _ = std::fs::remove_dir_all(dir);
}

/// FileMaker Pro on the server's own machine sends no `BI_DIR_IIOP` context,
/// and drops a connection that brings it a `Notify`: what changed comes in
/// the back channel of its next `Perform` or `Tickle`.
#[test]
fn a_one_way_client_is_told_in_its_replies() {
    let (dir, fx) = common::build("oneway");
    let host = ok(Host::open_dir(&dir, basecraft_server::random_u64));
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let addr = ok(l.local_addr());
    let config = Arc::new(Config::new("test-host".into(), Arc::new(host)));
    std::thread::spawn(move || serve(l, config));
    let mut a = Client::connect(addr);
    let file = open_login(&mut a, "alice");
    let mut b = Client::connect_as(addr, true);
    open_login(&mut b, "");
    let mut st = Push::default();
    st.u32(u32::MAX)
        .u32(1)
        .u32(0)
        .u8(file as u8)
        .u32(0xffff_fffd);
    assert_eq!(b.perform(0x3F, file, &st.done()), [0, 0]);

    // A deletes a record, B asks for another, then another delete.
    let tp = fmp12::save::path_elem(fx.table);
    let mut delete = |rec: u8| {
        let mut st = Push::default();
        st.data(&[
            0x80, 0x28, tp[0], tp[1], 0x80, 0x20, 5, 0x80, 1, rec, 3, 0x40, 0x40, 0x40,
        ]);
        st.raw(&[0; 16]).u16(0xffff).u16(1).u32(3);
        a.perform(0x46, file, &st.done());
        // Longer than notifications wait.
        std::thread::sleep(Duration::from_millis(600));
        let rec = [tp.clone(), vec![5], vec![rec]];
        let msg = basecraft_server::notify::message(0x401, 1, -3, &rec);
        [&[0xff, 0x00][..], &msg].concat()
    };
    let told = delete(2);
    let mut st = Push::default();
    let rec = [fmp12::save::path_elem(fx.table), vec![5], vec![1]];
    st.raw(&[0; 20]).raw(&[0xff, 0xff, 0]).key(&rec);
    let st = st.done();
    let (_, back) = b.perform_back(0x5A, file, &st);
    assert_eq!(back, told);
    let told = delete(3);
    let body = tickle(&b);
    let r = b.call("Tickle", &body);
    assert_eq!(ok(Decoder::new(&r, 0, true).octets()), told);
    // Told once, and the host called nobody.
    b.perform(0x5A, file, &st);
    assert!(b.host_ids.is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

/// A connection id is good only from the address its session was opened
/// from.
#[test]
fn sessions_belong_to_their_address() {
    let (dir, _) = common::build("addr");
    let host = ok(Host::open_dir(&dir, basecraft_server::random_u64));
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let addr = ok(l.local_addr());
    let config = Arc::new(Config::new("test-host".into(), Arc::new(host)));
    let c = config.clone();
    std::thread::spawn(move || serve(l, c));
    let mut a = Client::connect(addr);
    open_login(&mut a, "alice");
    let tickle = |conn: u32| {
        let s = ok(TcpStream::connect(addr));
        ok(s.set_read_timeout(Some(Duration::from_secs(10))));
        let mut c = Client {
            s,
            id: 2,
            conn,
            salt: [0; 16],
            notified: Vec::new(),
            host_ids: Vec::new(),
            one_way: false,
        };
        let h = RequestHeader {
            request_id: 2,
            response_expected: true,
            object_key: fm::OBJECT_KEY.to_vec(),
            operation: "Disconnect".into(),
            service_contexts: vec![],
        };
        let mut e = Encoder::new(true);
        e.ulong(conn);
        ok(c.s.write_all(&giop::encode_request(2, true, &h, &e.into_bytes())));
        let m = c.next_reply();
        ok(giop::parse_reply(&m)).0.reply_status
    };
    let set = |ip: [u8; 4]| {
        if let Ok(mut m) = config.addresses.lock() {
            m.insert(a.conn, ip.into());
        }
    };
    set([192, 0, 2, 1]);
    assert_eq!(tickle(a.conn), giop::REPLY_SYSTEM_EXCEPTION);
    set([127, 0, 0, 1]);
    assert_eq!(tickle(a.conn), 0);
    let _ = std::fs::remove_dir_all(dir);
}

/// A schema edit as FileMaker Pro sends it from Manage Database
/// (docs/protocol/schema.md §1): A adds a field; B, watching the file, is
/// told and downloads the new field catalogue.
#[test]
fn schema_edit_over_loopback() {
    let (dir, fx) = common::build("schema");
    let host = ok(Host::open_dir(&dir, basecraft_server::random_u64));
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let addr = ok(l.local_addr());
    let config = Arc::new(Config::new("test-host".into(), Arc::new(host)));
    std::thread::spawn(move || serve(l, config));
    let mut a = Client::connect(addr);
    let file = open_login(&mut a, "alice");
    let mut b = Client::connect(addr);
    open_login(&mut b, "");
    let mut st = Push::default();
    st.u32(u32::MAX)
        .u32(1)
        .u32(0)
        .u8(file as u8)
        .u32(0xffff_fffd);
    assert_eq!(b.perform(0x3F, file, &st.done()), [0, 0]);

    let tp = fmp12::save::path_elem(fx.table);
    let catalogue = vec![tp.clone(), vec![3]];
    let lock = |c: &mut Client, op: u8, key: &[Vec<u8>]| {
        let mut st = Push::default();
        st.u64(1).u32(u32::MAX);
        if op == 0x3C {
            st.u8(0);
        }
        st.key(key).u32(file).u32(1);
        if op == 0x3C {
            st.u32(0).u16(9);
        } else {
            st.u16(10).u16(9);
        }
        c.perform(op, file, &st.done())
    };
    let unlock = |c: &mut Client, key: &[Vec<u8>]| {
        let mut st = Push::default();
        st.u64(1).key(key).u32(file).u32(1).u16(10);
        c.perform(0x3E, file, &st.done())
    };
    // Lock the schema `[8]` and the catalogue, read it, upgrade, upload.
    assert_eq!(lock(&mut a, 0x3C, &[vec![8]]), [0, 0]);
    assert_eq!(lock(&mut a, 0x3C, &catalogue), [0, 0]);
    let mut st = Push::default();
    st.raw(&[0; 20]).raw(&[0xff, 0xff, 0]).key(&catalogue);
    let r = a.perform(0x0F, file, &st.done());
    assert_eq!(r[r.len() - 1], 2);
    assert_eq!(lock(&mut a, 0x3D, &catalogue), [0, 0]);

    let path = dir.join("Test.fmp12");
    let mut ed = ok(fmp12::schema_edit::Editor::open(&ok(fmp12::File::open(
        &path,
    ))));
    let spec = fmp12::schema_edit::FieldSpec::new("Note", fmp12::schema::DataType::Text);
    let note = ok(ed.add_field(fx.table, &spec));
    let edited = ok(ed.finish().and_then(fmp12::File::from_bytes));
    let es: Vec<_> = ok(fmp12::write::entries(&edited))
        .into_iter()
        .filter(|e| e.path.starts_with(&catalogue))
        .collect();
    let stream = basecraft_server::store::stream(es.iter(), catalogue.len());
    let mut st = Push::default();
    st.data(&stream).raw(&[0; 16]).u16(0xffff).u8(0);
    st.u16(0).u8(2).key(&catalogue);
    let r = a.perform(0x0D, file, &st.done());
    assert_eq!(r[20..], [0xff, 0xff, 0]);
    assert_eq!(unlock(&mut a, &catalogue).len(), 20);
    let mut st = Push::default();
    st.key(std::slice::from_ref(&tp));
    assert_eq!(a.perform(0x49, file, &st.done()), Vec::<u8>::new());
    unlock(&mut a, &[vec![8]]);

    // B is told: the catalogue (code 2), then the schema (code 3), in one
    // Notify or two.
    let item = basecraft_server::notify::message(2, 1, -3, &catalogue);
    let schema = basecraft_server::notify::message(3, 1, -3, &[vec![8]]);
    let mut got = b.wait_notify()[2..].to_vec();
    if got == item {
        got.extend_from_slice(&b.wait_notify()[2..]);
    }
    assert_eq!(got, [item, schema].concat());
    let mut st = Push::default();
    st.raw(&[0; 20]).raw(&[0xff, 0xff, 0]).key(&catalogue);
    let r = b.perform(0x5A, file, &st.done());
    let name = fmp12::save::encode_text("Note");
    assert!(r.windows(name.len()).any(|w| w == name));

    // On disk, BaseCraft reads the new field.
    let f = ok(fmp12::File::open(&path));
    let tables = ok(fmp12::schema::tables(&f));
    let t = tables.iter().find(|t| t.id == fx.table);
    assert_eq!(t.map(|t| t.fields[&note].name.as_str()), Some("Note"));
    let _ = std::fs::remove_dir_all(dir);
}

/// One clear-HTTP Admin API call from 127.0.0.1: status and body.
fn admin_call(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    auth: &str,
    body: &str,
) -> (u16, serde_json::Value) {
    let (status, b) = admin_bytes(addr, method, path, auth, body);
    (status, serde_json::from_slice(&b).unwrap_or_default())
}

/// [`admin_call`]'s status and body as sent.
fn admin_bytes(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    auth: &str,
    body: &str,
) -> (u16, Vec<u8>) {
    use std::io::{BufRead, BufReader, Read};
    let mut s = ok(TcpStream::connect(addr));
    let head = format!(
        "{method} /fmi/admin/api/v2{path} HTTP/1.1\r\nHost: x\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    ok(s.write_all(head.as_bytes()));
    let mut r = BufReader::new(s);
    let mut line = String::new();
    ok(r.read_line(&mut line));
    let status = line
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let mut len = 0;
    loop {
        let mut h = String::new();
        ok(r.read_line(&mut h));
        if h.trim().is_empty() {
            break;
        }
        if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
            len = v.trim().parse().unwrap_or(0);
        }
    }
    let mut b = vec![0; len];
    ok(r.read_exact(&mut b));
    (status, b)
}

/// The host closed this client's connection: a GIOP CloseConnection,
/// then the end of the stream.
fn closed_by_host(c: &mut Client) {
    let m = ok(giop::read_message(&mut c.s, 1 << 20)).unwrap_or_else(|| panic!("closed"));
    assert_eq!(m.header.msg_type, giop::MsgType::CloseConnection);
    assert!(matches!(
        giop::read_message(&mut c.s, 1 << 20),
        Ok(None) | Err(_)
    ));
}

/// API-03: the Admin API lists FileMaker Pro sessions, disconnects one
/// (its TCP connection closes, its session ends: a resumption is refused),
/// and closing a file disconnects the sessions that have it open; a new
/// session can no longer open it until it is opened again.
#[test]
fn admin_api_disconnects_clients() {
    let (dir, _) = common::build("api03-clients");
    // ADM-03: Access.log for this binary's sessions.
    let logs_dir = dir.with_extension("logs");
    ok(basecraft_server::logs::init(&logs_dir, 1 << 20));
    let host = ok(Host::open_dir(&dir, basecraft_server::random_u64));
    let acct = dir.with_extension("admin.json");
    ok(basecraft_server::admin::Account::save(
        &acct,
        "admin",
        "correct horse",
        1000,
    ));
    let mut config = Config::new("test-host".into(), Arc::new(host));
    config.admin = Some(ok(basecraft_server::admin::Account::load(&acct)));
    let config = Arc::new(config);
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let web = ok(TcpListener::bind("127.0.0.1:0"));
    let (addr, http) = (ok(l.local_addr()), ok(web.local_addr()));
    let (cert, _) = ok(basecraft_server::tls::self_signed(vec!["localhost".into()]));
    let c2 = config.clone();
    std::thread::spawn(move || serve(l, c2));
    std::thread::spawn(move || basecraft_server::http::serve(web, Arc::new(cert), config));

    let (_, j) = admin_call(
        http,
        "POST",
        "/user/auth",
        "Basic YWRtaW46Y29ycmVjdCBob3JzZQ==",
        "",
    );
    let tok = format!(
        "Bearer {}",
        j["response"]["token"].as_str().unwrap_or_default()
    );

    let mut a = Client::connect(addr);
    let file = open_login(&mut a, "alice");
    let mut b = Client::connect(addr);
    open_login(&mut b, "bob");
    let (st, j) = admin_call(http, "GET", "/clients", &tok, "");
    assert_eq!(st, 200);
    let list = j["response"]["clients"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(list.len(), 2);
    let alice = list
        .iter()
        .find(|c| c["userName"] == "alice")
        .unwrap_or_else(|| panic!("{j}"));
    assert_eq!(alice["id"], a.conn.to_string());
    assert_eq!(alice["ipaddress"], "127.0.0.1");
    assert_eq!(alice["guestFiles"][0]["accountName"], "Admin");
    assert_eq!(alice["guestFiles"][0]["filename"], "Test.fmp12");
    let (_, j) = admin_call(http, "GET", "/databases", &tok, "");
    assert_eq!(j["response"]["databases"][0]["clients"], 2);
    // A message to bob: accepted (logged only).
    let (st, j) = admin_call(
        http,
        "POST",
        &format!("/clients/{}/message", b.conn),
        &tok,
        r#"{"messageText": "Closing at six"}"#,
    );
    assert_eq!(
        (st, j["response"]["client"]["id"].as_str()),
        (200, Some(b.conn.to_string().as_str()))
    );

    // Disconnect alice: CloseConnection, socket closed, session gone.
    let (st, _) = admin_call(
        http,
        "DELETE",
        &format!("/clients/{}?messageText=Bye&graceTime=0", a.conn),
        &tok,
        "",
    );
    assert_eq!(st, 200);
    closed_by_host(&mut a);
    let (_, j) = admin_call(http, "GET", "/clients", &tok, "");
    assert_eq!(j["response"]["fmproCount"], 1);
    // ADM-03: alice's connection, file open, file close and disconnection.
    let access = logs_dir.join("Access.log");
    let alice_closed = |t: &str| t.contains("	22	") && t.contains("alice");
    for _ in 0..40 {
        if std::fs::read_to_string(&access).is_ok_and(|t| alice_closed(&t)) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let log = std::fs::read_to_string(&access).unwrap_or_default();
    for id in ["638", "94", "98", "22"] {
        assert!(
            log.contains(&format!("	{id}	")),
            "{id} missing:
{log}"
        );
    }
    assert!(
        log.contains("as \"Admin\"") && log.contains("[127.0.0.1]"),
        "{log}"
    );
    assert!(log.lines().all(|l| l.split('\t').count() == 5));
    assert_eq!(
        admin_call(http, "DELETE", &format!("/clients/{}", a.conn), &tok, "").0,
        404
    );
    // Not kept for a resumption: its connection id is refused.
    let mut again = Client::connect(addr);
    let mut e = Encoder::new(true);
    e.ulong(a.conn);
    e.string("");
    e.ulong(1 << 20);
    e.octets(&[
        0x52, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    let h = RequestHeader {
        request_id: again.id,
        response_expected: true,
        object_key: fm::OBJECT_KEY.to_vec(),
        operation: "Perform".into(),
        service_contexts: vec![],
    };
    ok(again
        .s
        .write_all(&giop::encode_request(2, true, &h, &e.into_bytes())));
    let m = again.next_reply();
    assert_eq!(
        ok(giop::parse_reply(&m)).0.reply_status,
        giop::REPLY_SYSTEM_EXCEPTION
    );

    // Closing the file disconnects bob; a new session cannot open it.
    let (st, _) = admin_call(
        http,
        "PATCH",
        &format!("/databases/{file}"),
        &tok,
        r#"{"status": "CLOSED", "messageText": "Maintenance"}"#,
    );
    assert_eq!(st, 200);
    closed_by_host(&mut b);
    let mut c = Client::connect(addr);
    let mut st_ = Push::default();
    st_.raw(&[0; 12])
        .text("Test.fmp12")
        .text("127.0.0.1")
        .u16(8);
    let r = c.perform(0x4E, 0, &st_.done());
    assert_ne!(error(&r), 0, "a closed file does not open");
    let (st, _) = admin_call(
        http,
        "PATCH",
        &format!("/databases/{file}"),
        &tok,
        r#"{"status": "OPENED"}"#,
    );
    assert_eq!(st, 200);
    open_login(&mut c, "carol");
    let _ = std::fs::remove_file(&acct);
    let _ = std::fs::remove_dir_all(&dir);
}

/// SEC-05: a role with a home folder sees and touches the files of that
/// folder only, additional database folders included, and their clients;
/// a folder whose name only starts the same is another one. API-03: a
/// close with `graceTime` leaves the clients that long.
#[test]
fn roles_keep_to_their_folder_and_close_has_a_grace_time() {
    let (dir, _) = common::build("sec05-home");
    let mut second = dir.clone().into_os_string();
    second.push("2");
    let second = std::path::PathBuf::from(second);
    ok(std::fs::create_dir_all(&second));
    ok(std::fs::copy(
        dir.join("Test.fmp12"),
        second.join("Other.fmp12"),
    ));
    let mut host = ok(Host::open_dir(&dir, basecraft_server::random_u64));
    ok(host.add_dir(&second, basecraft_server::random_u64));
    let acct = dir.with_extension("admin.json");
    ok(basecraft_server::admin::Account::save(
        &acct,
        "admin",
        "correct horse",
        1000,
    ));
    let mut config = Config::new("test-host".into(), Arc::new(host));
    config.admin = Some(ok(basecraft_server::admin::Account::load(&acct)));
    let config = Arc::new(config);
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let web = ok(TcpListener::bind("127.0.0.1:0"));
    let (addr, http) = (ok(l.local_addr()), ok(web.local_addr()));
    let (cert, _) = ok(basecraft_server::tls::self_signed(vec!["localhost".into()]));
    let c2 = config.clone();
    std::thread::spawn(move || serve(l, c2));
    std::thread::spawn(move || basecraft_server::http::serve(web, Arc::new(cert), config));
    let login = |user: &str, password: &str| {
        let basic = common::basic(user, password);
        let (_, j) = admin_call(http, "POST", "/user/auth", &basic, "");
        format!(
            "Bearer {}",
            j["response"]["token"].as_str().unwrap_or_default()
        )
    };
    let root = login("admin", "correct horse");
    let (_, j) = admin_call(http, "GET", "/databases", &root, "");
    let dbs = j["response"]["databases"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(dbs.len(), 2);
    let mut roles = Vec::new();
    for (i, d) in dbs.iter().enumerate() {
        let name = format!("role{i}");
        // The home folder with and without its last slash.
        let home = d["folder"].as_str().unwrap_or_default();
        let home = if i == 0 {
            home.trim_end_matches('/')
        } else {
            home
        };
        let body = serde_json::json!({"name": name, "password": "role pass 1",
            "homeFolder": home, "db_pri": true});
        let (st, j) = admin_call(http, "POST", "/server/adminrole", &root, &body.to_string());
        assert_eq!(st, 200, "{j}");
        roles.push(login(&name, "role pass 1"));
    }
    let seen = |tok: &str| {
        let (_, j) = admin_call(http, "GET", "/databases", tok, "");
        j["response"]["databases"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|d| d["filename"].as_str().unwrap_or_default().to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(seen(&roles[0]), ["Test.fmp12"]);
    assert_eq!(seen(&roles[1]), ["Other.fmp12"]);
    let url = |i: usize| format!("/databases/{}", dbs[i]["id"].as_str().unwrap_or_default());
    let close = r#"{"status": "CLOSED"}"#;
    assert_eq!(admin_call(http, "PATCH", &url(1), &roles[0], close).0, 404);
    assert_eq!(admin_call(http, "GET", &url(0), &roles[1], "").0, 404);

    // alice has Test.fmp12 open: only the first role sees her.
    let mut alice = Client::connect(addr);
    open_login(&mut alice, "alice");
    let clients = |tok: &str| admin_call(http, "GET", "/clients", tok, "").1["response"].clone();
    assert_eq!(clients(&roles[1])["clients"], serde_json::json!([]));
    assert_eq!(clients(&roles[0])["clients"][0]["userName"], "alice");
    let one = format!("/clients/{}", alice.conn);
    assert_eq!(admin_call(http, "DELETE", &one, &roles[1], "").0, 404);
    let hi = r#"{"messageText": "hi"}"#;
    let message = format!("{one}/message");
    assert_eq!(admin_call(http, "POST", &message, &roles[1], hi).0, 404);
    assert_eq!(admin_call(http, "POST", &message, &roles[0], hi).0, 200);

    // A grace time that is not a whole number of seconds: refused, and
    // nobody is cut off.
    for g in ["\"90s\"", "-1", "1.5", "true", "\"\""] {
        for (path, status) in [
            (url(0).as_str(), "CLOSED"),
            ("/databases", "CLOSED"),
            ("/server/status", "STOPPED"),
        ] {
            let body = format!(r#"{{"status": "{status}", "graceTime": {g}}}"#);
            let (st, j) = admin_call(http, "PATCH", path, &root, &body);
            assert_eq!(st, 400, "{path} {body}: {j}");
        }
    }
    let wrong = format!("{one}?graceTime=90s");
    assert_eq!(admin_call(http, "DELETE", &wrong, &root, "").0, 400);
    assert_eq!(clients(&root)["clients"][0]["userName"], "alice");

    // The grace time, as a number or text, then the disconnection; none
    // is waited when nobody has a file open.
    let began = std::time::Instant::now();
    let slow = r#"{"status": "CLOSED", "graceTime": 1.0}"#;
    assert_eq!(admin_call(http, "PATCH", &url(0), &roles[0], slow).0, 200);
    assert!(began.elapsed() >= Duration::from_secs(1));
    closed_by_host(&mut alice);
    let open = r#"{"status": "OPENED"}"#;
    assert_eq!(admin_call(http, "PATCH", &url(0), &root, open).0, 200);
    let mut bob = Client::connect(addr);
    open_login(&mut bob, "bob");
    let began = std::time::Instant::now();
    let stop = r#"{"status": "STOPPED", "graceTime": "1"}"#;
    assert_eq!(
        admin_call(http, "PATCH", "/server/status", &root, stop).0,
        200
    );
    assert!(began.elapsed() >= Duration::from_secs(1));
    closed_by_host(&mut bob);
    let began = std::time::Instant::now();
    let stop = r#"{"status": "STOPPED", "graceTime": 60}"#;
    assert_eq!(
        admin_call(http, "PATCH", "/server/status", &root, stop).0,
        200
    );
    assert!(began.elapsed() < Duration::from_secs(30));
    let _ = std::fs::remove_file(&acct);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&second);
}

/// Closing a file, or stopping the server, through the Admin API ends the
/// endless script a client waits for (Perform Script on Server) once the
/// grace time is over, nothing saved. Meanwhile the databases are listed,
/// and another file closes without waiting for the script.
#[test]
fn close_and_stop_end_a_script_a_client_waits_for() {
    use fmp12::scripts::{Script, Step, id};
    let (dir, fx) = common::build("host04-close");
    let path = dir.join("Test.fmp12");
    let endless = Script {
        id: 1,
        name: "Endless".into(),
        options: 8,
        steps: [id::NEW_RECORD, id::LOOP, id::END_LOOP]
            .into_iter()
            .map(Step::new)
            .collect(),
    };
    let file = ok(fmp12::File::open(&path));
    let bytes = ok(fmp12::scripts_save::save_scripts(&file, &[endless]));
    ok(std::fs::write(&path, bytes));
    // Closed before Test.fmp12 when the server stops.
    ok(std::fs::copy(&path, dir.join("Other.fmp12")));
    let host = Arc::new(ok(Host::open_dir(&dir, basecraft_server::random_u64)));
    let names: Vec<&str> = host.files.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["Other.fmp12", "Test.fmp12"]);
    let (other, test) = (&host.files[0], &host.files[1]);
    let acct = dir.with_extension("admin.json");
    ok(basecraft_server::admin::Account::save(
        &acct,
        "admin",
        "correct horse",
        1000,
    ));
    let mut config = Config::new("test-host".into(), host.clone());
    config.admin = Some(ok(basecraft_server::admin::Account::load(&acct)));
    let config = Arc::new(config);
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let web = ok(TcpListener::bind("127.0.0.1:0"));
    let (addr, http) = (ok(l.local_addr()), ok(web.local_addr()));
    let (cert, _) = ok(basecraft_server::tls::self_signed(vec!["localhost".into()]));
    let c2 = config.clone();
    std::thread::spawn(move || serve(l, c2));
    std::thread::spawn(move || basecraft_server::http::serve(web, Arc::new(cert), config));
    let basic = common::basic("admin", "correct horse");
    let (_, j) = admin_call(http, "POST", "/user/auth", &basic, "");
    let token = j["response"]["token"].as_str().unwrap_or_default();
    let tok = format!("Bearer {token}");
    // A call that must answer although the script never ends by itself.
    let call = |method: &'static str, path: &str, body: &'static str| {
        let (tx, rx) = std::sync::mpsc::channel();
        let (path, tok) = (path.to_string(), tok.clone());
        let began = std::time::Instant::now();
        std::thread::spawn(move || tx.send(admin_call(http, method, &path, &tok, body)));
        let (st, j) = rx
            .recv_timeout(Duration::from_secs(30))
            .unwrap_or_else(|_| panic!("{method} {body}: waits for the script"));
        assert_eq!(st, 200, "{method} {body}: {j}");
        (j, began.elapsed())
    };
    let until = |what: &str, done: &dyn Fn() -> bool| {
        let t = std::time::Instant::now();
        while !done() {
            assert!(t.elapsed() < Duration::from_secs(60), "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    let running = || test.db.try_lock().is_err();
    let run = || {
        let mut c = Client::connect(addr);
        let file = open_login(&mut c, "carol");
        assert_eq!(file, test.id);
        let mut st = Push::default();
        st.raw(&[0; 8])
            .text("")
            .key(&[fmp12::save::path_elem(1)])
            .u16(0);
        let mut cmd = vec![0x1E, 0, 0, 0, 0, 0, 0, 1];
        cmd.extend(1u32.to_be_bytes());
        cmd.extend(file.to_be_bytes());
        cmd.extend(0u32.to_be_bytes());
        cmd.extend(st.done());
        let mut e = Encoder::new(true);
        e.ulong(c.conn);
        e.string("");
        e.ulong(1 << 20);
        e.octets(&cmd);
        let h = RequestHeader {
            request_id: c.id,
            response_expected: true,
            object_key: fm::OBJECT_KEY.to_vec(),
            operation: "Perform".into(),
            service_contexts: vec![],
        };
        let b = giop::encode_request(2, true, &h, &e.into_bytes());
        ok(c.s.write_all(&b));
        until("the script starts", &running);
        // Into its loop: closed sooner, it would not have run at all.
        std::thread::sleep(Duration::from_secs(1));
        assert!(running(), "the script runs");
        c
    };
    let ended = |c: Client| {
        until("the script ends", &|| !running());
        let f = ok(fmp12::File::open(&path));
        let db =
            engine::Database::load_as(&f, "Admin", "test123").unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(db.table(fx.table).map(|t| t.records.len()), Some(3));
        // The client is disconnected: its stream ends.
        let mut s = c.s;
        let mut rest = Vec::new();
        match std::io::Read::read_to_end(&mut s, &mut rest) {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => panic!("still connected"),
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => panic!("still connected"),
            _ => {}
        }
    };
    let opened = r#"{"status": "OPENED"}"#;
    let (test_url, other_url) = (
        format!("/databases/{}", test.id),
        format!("/databases/{}", other.id),
    );

    let c = run();
    let (j, _) = call("GET", "/databases", "");
    assert_eq!(j["response"]["databases"][1]["clients"], 1);
    call("PATCH", &other_url, r#"{"status": "CLOSED"}"#);
    assert!(running(), "only the other file is closed");
    let (_, took) = call(
        "PATCH",
        &test_url,
        r#"{"status": "CLOSED", "graceTime": 1}"#,
    );
    assert!(took >= Duration::from_secs(1), "{took:?}");
    ended(c);
    for url in [&test_url, &other_url] {
        call("PATCH", url, opened);
    }

    let c = run();
    call(
        "PATCH",
        &test_url,
        r#"{"status": "CLOSED", "graceTime": 0}"#,
    );
    ended(c);
    call("PATCH", &test_url, opened);

    let c = run();
    call("PATCH", "/server/status", r#"{"status": "STOPPED"}"#);
    ended(c);
    let _ = std::fs::remove_file(&acct);
    let _ = std::fs::remove_dir_all(&dir);
}

/// ADM-02: `fmsadmin restart server` starts the server again after a
/// grace time longer than the token's idle time and than `-w`, with a
/// client that stays connected.
#[test]
fn restart_outlasts_the_token_and_the_wait() {
    use basecraft_server::{admin::Account, fmsadmin, hosting::FileState};
    let (dir, _) = common::build("adm02-restart");
    let host = Arc::new(ok(Host::open_dir(&dir, basecraft_server::random_u64)));
    let acct = dir.with_extension("admin.json");
    ok(Account::save(&acct, "admin", "test123", 1000));
    let mut config = Config::new("test-host".into(), host.clone());
    config.admin = Some(ok(Account::load(&acct)));
    config.admin_api.idle = Duration::from_secs(1);
    let config = Arc::new(config);
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let web = ok(TcpListener::bind("127.0.0.1:0"));
    let (addr, http) = (ok(l.local_addr()), ok(web.local_addr()));
    let (cert, _) = ok(basecraft_server::tls::self_signed(vec!["localhost".into()]));
    let c2 = config.clone();
    std::thread::spawn(move || serve(l, c2));
    std::thread::spawn(move || basecraft_server::http::serve(web, Arc::new(cert), config));
    let mut alice = Client::connect(addr);
    open_login(&mut alice, "alice");

    let port = http.port().to_string();
    let args = [
        "-u", "admin", "-p", "test123", "--port", &port, "restart", "server", "-t", "4", "-w", "2",
    ]
    .map(String::from);
    let (o, w) = ok(fmsadmin::parse(&args));
    let restart = std::thread::spawn(move || {
        let mut out = String::new();
        fmsadmin::run(&o, &w, &mut out).map(|()| out)
    });
    // Another login, which drops lapsed tokens, during the grace time.
    std::thread::sleep(Duration::from_secs(2));
    let basic = common::basic("admin", "test123");
    assert_eq!(admin_call(http, "POST", "/user/auth", &basic, "").0, 200);
    let r = restart.join().unwrap_or_else(|_| panic!("restart"));
    assert_eq!(r, Ok("Server STOPPED\nServer RUNNING\n".to_string()));
    closed_by_host(&mut alice);
    assert_eq!(host.files[0].state(), FileState::Open);
    let _ = std::fs::remove_file(&acct);
    let _ = std::fs::remove_dir_all(&dir);
}

/// NET-04: repeated wrong passwords lock the account out of the file
/// (214) whatever the password, until the window has passed; other
/// accounts are not affected.
#[test]
fn login_lockout() {
    let (dir, _) = common::build("net04-lockout");
    let mut host = ok(Host::open_dir(&dir, basecraft_server::random_u64));
    host.lockout = basecraft_server::lockout::Lockout::new(3, Duration::from_millis(600));
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let addr = ok(l.local_addr());
    let config = Arc::new(Config::new("test-host".into(), Arc::new(host)));
    std::thread::spawn(move || serve(l, config));

    let mut c = Client::connect(addr);
    for _ in 0..3 {
        assert_eq!(error(&open_as_pw(&mut c, "a", "Admin", "wrong").1), 212);
    }
    // Locked: even the right password is refused.
    assert_eq!(error(&open_as_pw(&mut c, "a", "Admin", "test123").1), 214);
    assert_eq!(error(&open_as_pw(&mut c, "a", "admin", "test123").1), 214);
    // Another account logs in.
    assert_eq!(open_as(&mut c, "b", "user").1[..3], [0, 9, 1]);
    std::thread::sleep(Duration::from_millis(700));
    open_login(&mut c, "a");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Closing an encrypted file, or opening it, while a script runs on it
/// waits for the script without holding the store the script saves to.
#[test]
fn encrypted_file_closed_during_a_script() {
    let (dir, _) = common::build("sec04-lock");
    common::encrypt(&dir.join("Test.fmp12"), "Ear pass 1");
    let host = ok(Host::open_dir(&dir, basecraft_server::random_u64));
    let f = &host.files[0];
    ok(f.unlock("Ear pass 1"));
    let free_while = |act: &(dyn Fn() + Sync)| {
        std::thread::scope(|s| {
            let script = ok(f.db.lock());
            let h = s.spawn(act);
            std::thread::sleep(Duration::from_millis(500));
            let free = f.store.try_lock().is_ok();
            drop(script);
            ok(h.join().map_err(|_| "panicked"));
            free
        })
    };
    assert!(free_while(&|| f.forget_key()));
    assert!(f.needs_key());
    assert!(free_while(&|| ok(f.unlock("Ear pass 1"))));
    assert!(!f.needs_key());
    let _ = std::fs::remove_dir_all(&dir);
}

/// SEC-04: an encrypted file stays closed until an administrator opens
/// it with its encryption password (wrong ones refused); a saved
/// password opens it again after a close, and at the next start;
/// FileMaker Pro clients then log in as to any file.
#[test]
fn encrypted_file_hosted() {
    let (dir, _) = common::build("sec04-ear");
    let path = dir.join("Test.fmp12");
    common::encrypt(&path, "Ear pass 1");
    let keys = dir.with_extension("keys.json");
    let _ = std::fs::remove_file(&keys);
    let host = ok(Host::open_dir_keys(
        &dir,
        basecraft_server::random_u64,
        Some(&keys),
    ));
    assert_eq!(host.files.len(), 1);
    assert!(host.files[0].needs_key());
    let acct = dir.with_extension("admin.json");
    ok(basecraft_server::admin::Account::save(
        &acct,
        "admin",
        "correct horse",
        1000,
    ));
    let mut config = Config::new("test-host".into(), Arc::new(host));
    config.admin = Some(ok(basecraft_server::admin::Account::load(&acct)));
    let config = Arc::new(config);
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let web = ok(TcpListener::bind("127.0.0.1:0"));
    let (addr, http) = (ok(l.local_addr()), ok(web.local_addr()));
    let (cert, _) = ok(basecraft_server::tls::self_signed(vec!["localhost".into()]));
    let c2 = config.clone();
    std::thread::spawn(move || serve(l, c2));
    std::thread::spawn(move || basecraft_server::http::serve(web, Arc::new(cert), config));
    let (_, j) = admin_call(
        http,
        "POST",
        "/user/auth",
        "Basic YWRtaW46Y29ycmVjdCBob3JzZQ==",
        "",
    );
    let tok = format!(
        "Bearer {}",
        j["response"]["token"].as_str().unwrap_or_default()
    );

    let (_, j) = admin_call(http, "GET", "/databases", &tok, "");
    let db = &j["response"]["databases"][0];
    assert_eq!(db["isEncrypted"], true);
    assert_eq!(db["status"], "CLOSED");
    assert_eq!(db["decryptHint"], "the usual");
    assert_eq!(db["hasSavedDecryptKey"], false);
    let id = db["id"].as_str().unwrap_or_default().to_string();
    let url = format!("/databases/{id}");
    // A download is the encrypted file, closed without its password or
    // (below) open.
    let on_disk = ok(std::fs::read(&path));
    let downloaded_encrypted = || {
        let (st, zip) = admin_bytes(http, "GET", &url, &tok, "");
        st == 200 && zip[30 + "Test.fmp12".len()..].starts_with(&on_disk)
    };
    assert!(downloaded_encrypted());
    // Closed: FileMaker Pro cannot open it.
    let mut c = Client::connect(addr);
    let mut st = Push::default();
    st.raw(&[0; 12]).text("Test.fmp12").text("127.0.0.1").u16(8);
    assert_eq!(error(&c.perform(0x4E, 0, &st.done())), 802);
    // No key, a wrong key: refused.
    assert_eq!(
        admin_call(http, "PATCH", &url, &tok, r#"{"status": "OPENED"}"#).0,
        400
    );
    let wrong = r#"{"status": "OPENED", "key": "Ear pass 2"}"#;
    assert_eq!(admin_call(http, "PATCH", &url, &tok, wrong).0, 400);
    let right = r#"{"status": "OPENED", "key": "Ear pass 1", "saveKey": true}"#;
    let (st, j) = admin_call(http, "PATCH", &url, &tok, right);
    assert_eq!(st, 200, "{j}");
    let text = ok(std::fs::read_to_string(&keys));
    assert!(text.contains("Ear pass 1"));
    assert!(downloaded_encrypted());
    open_login(&mut c, "alice");
    // Closed and opened again without the key: the saved one is used.
    let closed = r#"{"status": "CLOSED"}"#;
    assert_eq!(admin_call(http, "PATCH", &url, &tok, closed).0, 200);
    assert_eq!(
        admin_call(http, "PATCH", &url, &tok, r#"{"status": "OPENED"}"#).0,
        200
    );
    let (_, j) = admin_call(http, "GET", "/databases", &tok, "");
    assert_eq!(j["response"]["databases"][0]["hasSavedDecryptKey"], true);
    // The next start opens it with the saved key.
    let again = ok(Host::open_dir_keys(
        &dir,
        basecraft_server::random_u64,
        Some(&keys),
    ));
    assert!(!again.files[0].needs_key());
    assert_eq!(
        again.files[0].state(),
        basecraft_server::hosting::FileState::Open
    );
    // Key cleared, closed: it needs the key again.
    let clear = r#"{"status": "OPENED", "key": "Ear pass 1", "saveKey": false}"#;
    assert_eq!(admin_call(http, "PATCH", &url, &tok, closed).0, 200);
    assert_eq!(admin_call(http, "PATCH", &url, &tok, clear).0, 200);
    assert!(!ok(std::fs::read_to_string(&keys)).contains("Ear pass 1"));
    assert_eq!(admin_call(http, "PATCH", &url, &tok, closed).0, 200);
    assert_eq!(
        admin_call(http, "PATCH", &url, &tok, r#"{"status": "OPENED"}"#).0,
        400
    );
    // Still encrypted on disk.
    assert!(fmp12::ear::is_encrypted(&ok(std::fs::read(&path))));
    for f in [acct, keys] {
        let _ = std::fs::remove_file(f);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A hosted test file served on a loopback port, its settings changed by
/// `set`.
fn serving(
    tag: &str,
    set: impl FnOnce(&mut Config),
) -> (
    std::path::PathBuf,
    common::Fixture,
    Arc<Config>,
    std::net::SocketAddr,
) {
    let (dir, fx) = common::build(tag);
    let host = ok(Host::open_dir(&dir, basecraft_server::random_u64));
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let addr = ok(l.local_addr());
    let mut config = Config::new("test-host".into(), Arc::new(host));
    set(&mut config);
    let config = Arc::new(config);
    let c = config.clone();
    std::thread::spawn(move || serve(l, c));
    (dir, fx, config, addr)
}

/// `REQUEST_NOTIFICATION` as captured, id -3.
fn subscribe(c: &mut Client, file: u32) {
    let mut st = Push::default();
    st.u32(u32::MAX).u32(1).u32(0);
    st.u8(file as u8).u32(0xffff_fffd);
    assert_eq!(c.perform(0x3F, file, &st.done()), [0, 0]);
}

/// Upload and commit of record `rec` with City `town`.
fn edit(c: &mut Client, file: u32, fx: &common::Fixture, rec: u8, town: &str) -> Vec<u8> {
    let tp = fmp12::save::path_elem(fx.table);
    let mut d = vec![0x20, rec, 0x80];
    d.extend(fmp12::write::encode(&fmp12::write::Item::Kv {
        key: fx.city,
        data: fmp12::save::encode_text(town),
    }));
    d.extend([0x40, 0x40]);
    let mut st = Push::default();
    st.data(&d).raw(&[0; 16]).u16(0xffff).u32(0x82);
    st.key(&[tp.clone(), vec![5]]);
    c.perform(0x0E, file, &st.done());
    let mut d = vec![
        0x80, 0x28, tp[0], tp[1], 0x80, 0x20, 0x05, 0x80, 0x20, rec, 0x80,
    ];
    for e in basecraft_server::store::id_set_entries(&[], &[fx.city].into()) {
        d.extend(e.item);
    }
    d.extend([0x40; 4]);
    let mut st = Push::default();
    st.data(&d).raw(&[0; 16]).u16(0xffff).u16(1).u32(1);
    c.perform(0x46, file, &st.done())
}

/// The logical connection of `c` on a new TCP connection, as FileMaker
/// Pro resumes one (notifications.md §5).
fn resumed(c: &Client, addr: std::net::SocketAddr) -> Client {
    let s = ok(TcpStream::connect(addr));
    ok(s.set_read_timeout(Some(Duration::from_secs(10))));
    Client {
        s,
        id: 2,
        conn: c.conn,
        salt: c.salt,
        notified: Vec::new(),
        host_ids: Vec::new(),
        one_way: false,
    }
}

/// Asks for the whole file 600 times over and reads nothing.
fn flood(b: &mut Client, file: u32) {
    let mut cmd = vec![0x5A, 0, 0, 0, 0, 0, 0, 1];
    cmd.extend(1u32.to_be_bytes());
    cmd.extend(file.to_be_bytes());
    cmd.extend(0u32.to_be_bytes());
    let mut st = Push::default();
    st.raw(&[0; 20]).raw(&[0xff, 0xff, 0]).key(&[]);
    cmd.extend(st.done());
    let mut e = Encoder::new(true);
    e.ulong(b.conn);
    e.string("");
    e.ulong(1 << 20);
    e.octets(&cmd);
    let h = RequestHeader {
        request_id: b.id,
        response_expected: true,
        object_key: fm::OBJECT_KEY.to_vec(),
        operation: "Perform".into(),
        service_contexts: vec![],
    };
    let one = giop::encode_request(2, true, &h, &e.into_bytes());
    for _ in 0..600 {
        ok(b.s.write_all(&one));
    }
}

/// A client that asks for data and stops reading holds up nobody else.
#[test]
fn stalled_client_blocks_nobody() {
    let (dir, fx, _, addr) = serving("stalled", |_| {});
    let mut a = Client::connect(addr);
    let file = open_login(&mut a, "alice");
    let mut b = Client::connect(addr);
    open_login(&mut b, "bob");
    subscribe(&mut b, file);
    flood(&mut b, file);
    std::thread::sleep(Duration::from_millis(1500));
    let t = std::time::Instant::now();
    for town in ["Leeds", "York", "Bath"] {
        assert_eq!(edit(&mut a, file, &fx, 2, town).len(), 23);
        std::thread::sleep(Duration::from_millis(300));
    }
    subscribe(&mut a, file);
    assert!(t.elapsed() < Duration::from_secs(6), "{:?}", t.elapsed());
    drop(b);
    let _ = std::fs::remove_dir_all(dir);
}

/// A client that takes nothing for the write time-out is disconnected.
#[test]
fn stalled_client_is_disconnected() {
    let (dir, _, _, addr) = serving("stalled-out", |c| c.write_timeout = Duration::from_secs(1));
    let mut b = Client::connect(addr);
    let file = open_login(&mut b, "bob");
    flood(&mut b, file);
    std::thread::sleep(Duration::from_secs(4));
    let mut got = 0;
    while let Ok(Some(_)) = giop::read_message(&mut b.s, 1 << 22) {
        got += 1;
    }
    assert!(got < 600, "{got} replies");
    let _ = std::fs::remove_dir_all(dir);
}

/// An encrypted file forgets its key while a server script runs on it:
/// both end.
#[test]
fn key_forgotten_during_a_script() {
    let (dir, fx) = common::build("forget");
    let path = dir.join("Test.fmp12");
    common::encrypt(&path, "Ear pass 1");
    let host = Arc::new(ok(Host::open_dir(&dir, basecraft_server::random_u64)));
    ok(host.files[0].unlock("Ear pass 1"));
    // No script starts on a closed file.
    let open = host.files[0].act(basecraft_server::hosting::Action::Open);
    assert!(open.is_some());
    let (started, wait) = std::sync::mpsc::channel();
    let (done, ended) = std::sync::mpsc::channel();
    let (h, d) = (host.clone(), done.clone());
    std::thread::spawn(move || {
        let r = basecraft_server::scripts::transact(&h.files[0], 0, "Admin", "test123", |db, _| {
            let _ = started.send(());
            std::thread::sleep(Duration::from_millis(700));
            let t = db.tables.iter_mut().find(|t| t.id == fx.table);
            if let Some(r) = t.and_then(|t| t.records.first_mut()) {
                r.values.insert(fx.city, "Leeds".into());
                r.modifications += 1;
            }
            Ok(())
        });
        let _ = d.send(r.is_ok());
    });
    ok(wait.recv());
    std::thread::spawn(move || {
        host.files[0].forget_key();
        let _ = done.send(host.files[0].needs_key());
    });
    for _ in 0..2 {
        assert_eq!(ended.recv_timeout(Duration::from_secs(10)), Ok(true));
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// The network of a client goes without a word to the host; the client
/// comes back on a new TCP connection. When the host at last drops the old
/// connection, the locks taken since stay.
#[test]
fn silent_connection_replaced() {
    let (dir, fx, _, addr) = serving("silent", |c| c.idle_timeout = Duration::from_secs(8));
    let rec = |n: u8| vec![fmp12::save::path_elem(fx.table), vec![5], vec![n]];
    let mut a = Client::connect(addr);
    let file = open_login(&mut a, "alice");
    let mut c = Client::connect(addr);
    open_login(&mut c, "carol");
    subscribe(&mut c, file);
    // A is back soon, C after more than half the idle time.
    std::thread::sleep(Duration::from_secs(3));
    let mut a2 = resumed(&a, addr);
    assert_eq!(lock(&mut a2, file, &rec(1))[..2], [1, 0]);
    std::thread::sleep(Duration::from_secs(2));
    let mut c2 = resumed(&c, addr);
    assert_eq!(lock(&mut c2, file, &rec(2))[..2], [1, 0]);
    std::thread::sleep(Duration::from_secs(4));
    let mut b = Client::connect(addr);
    open_login(&mut b, "bob");
    for n in [1, 2] {
        assert_eq!(error(&lock(&mut b, file, &rec(n))), 8003, "record {n}");
    }
    // C is told of changes on the connection it uses.
    assert_eq!(edit(&mut b, file, &fx, 3, "Leeds").len(), 23);
    assert!(c2.wait_notify().len() > 2);
    // A goes on where it was.
    assert_eq!(edit(&mut a2, file, &fx, 1, "York").len(), 23);
    let _ = std::fs::remove_dir_all(dir);
}

/// A client that used an extra TCP connection, closed since, then crashed:
/// its locks go at once. While the extra one is open they stay, and go
/// with it.
#[test]
fn crash_after_an_extra_connection() {
    let (dir, fx, _, addr) = serving("extra", |_| {});
    let rec = vec![fmp12::save::path_elem(fx.table), vec![5], vec![1]];
    let mut b = Client::connect(addr);
    let file = open_login(&mut b, "bob");
    for extra_first in [true, false] {
        let mut a = Client::connect(addr);
        open_login(&mut a, "alice");
        assert_eq!(lock(&mut a, file, &rec)[..2], [1, 0]);
        let mut extra = resumed(&a, addr);
        extra.perform(0x52, file, &[]);
        let (one, two) = if extra_first { (extra, a) } else { (a, extra) };
        for c in [one, two] {
            assert_eq!(error(&lock(&mut b, file, &rec)), 8003);
            drop(c);
            std::thread::sleep(Duration::from_millis(300));
        }
        assert_eq!(lock(&mut b, file, &rec)[..2], [1, 0]);
        let mut st = Push::default();
        st.u64(1).key(&rec).u32(file).u32(1).u16(9);
        b.perform(0x3E, file, &st.done());
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// A client that crashed leaves its place once the idle time-out has
/// passed, with no other client needed to go.
#[test]
fn crashed_client_leaves_its_place() {
    let (dir, _, _, addr) = serving("place", |c| {
        c.idle_timeout = Duration::from_secs(1);
        c.host
            .max_clients
            .store(1, std::sync::atomic::Ordering::Relaxed);
    });
    let mut a = Client::connect(addr);
    open_login(&mut a, "alice");
    let mut b = Client::connect(addr);
    assert_eq!(error(&open_as(&mut b, "bob", "Admin").1), 812);
    drop(b);
    std::thread::sleep(Duration::from_millis(100));
    drop(a);
    std::thread::sleep(Duration::from_millis(3000));
    let mut b = Client::connect(addr);
    open_login(&mut b, "bob");
    let _ = std::fs::remove_dir_all(dir);
}

/// Damaged messages (each octet changed in turn, cut short, grown) end at
/// most their own connection: another client is answered all along.
#[test]
fn damaged_messages_end_only_their_connection() {
    let (dir, _, _, addr) = serving("damaged", |c| c.idle_timeout = Duration::from_secs(5));
    let mut good = Client::connect(addr);
    let file = open_login(&mut good, "alice");
    let body = |f: &dyn Fn(&mut Encoder)| {
        let mut e = Encoder::new(true);
        f(&mut e);
        e.into_bytes()
    };
    let hex: String = include_str!("vectors/net02_v1_connect_body.hex")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .flat_map(|l| l.split_whitespace().skip(1))
        .collect();
    let connect: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| ok(u8::from_str_radix(&hex[i..i + 2], 16)))
        .collect();
    let conn = good.conn;
    let perform = body(&|e| {
        e.ulong(conn);
        e.string("");
        e.ulong(1 << 20);
        e.octets(&[
            0x52, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
        ]);
    });
    let mut frames: Vec<Vec<u8>> = [
        ("_is_a", body(&|e| e.string(fm::REPO_ID))),
        ("Connect", connect),
        ("Perform", perform),
    ]
    .into_iter()
    .map(|(op, b)| {
        let h = RequestHeader {
            request_id: 2,
            response_expected: true,
            object_key: fm::OBJECT_KEY.to_vec(),
            operation: op.into(),
            service_contexts: vec![],
        };
        giop::encode_request(2, true, &h, &b)
    })
    .collect();
    frames.push(giop::encode_locate_request(2, 2, fm::OBJECT_KEY));
    let mut seed = 0x9e37_79b9_u32;
    let mut random = move || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    let send = |m: &[u8]| {
        let mut s = ok(TcpStream::connect(addr));
        // The host may close before it has read everything.
        let _ = s.write_all(m);
        let _ = s.shutdown(std::net::Shutdown::Write);
        ok(s.set_read_timeout(Some(Duration::from_secs(10))));
        let mut all = Vec::new();
        let r = std::io::Read::read_to_end(&mut s, &mut all);
        if let Err(e) = r {
            assert!(
                !matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ),
                "not closed after {m:02x?}"
            );
        }
    };
    for f in &frames {
        for i in 0..f.len() {
            // The identification block is long and all alike.
            if i > 200 && i % 5 != 0 {
                continue;
            }
            let mut m = f.clone();
            m[i] ^= (random() % 255 + 1) as u8;
            send(&m);
            if i % 7 == 0 {
                send(&f[..i]);
                let mut m = f.clone();
                m.splice(i..i, (0..random() % 9).map(|x| x as u8));
                send(&m);
            }
        }
        // Lengths of the largest values.
        for i in (8..f.len().min(200)).step_by(4) {
            let mut m = f.clone();
            for b in m.iter_mut().skip(i).take(4) {
                *b = 0xff;
            }
            send(&m);
        }
        assert_eq!(good.perform(0x67, file, &[0; 12]), [0, 0, 0, 0x15]);
    }
    let _ = std::fs::remove_dir_all(dir);
}
