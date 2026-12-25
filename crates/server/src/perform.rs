//! `Perform` commands (docs/protocol/commands.md): one handler per opcode,
//! each popping its arguments and returning the reply stack.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use fmp12::security::{Level, LoginError, MODIFIABLE, NO_ACCESS, RecordAccess};
use fmp12::write::{Entry, Item};

use crate::auth;
use crate::hosting::{FileState, Host, Hosted};
use crate::lockout::{self, Lockout};
use crate::notify::{self, Outbox};
use crate::rights::{self, View};
use crate::stack::{self, Header, Key, Pop, Push, show};
use crate::store::{self, Change, Found, Upload};

/// FileMaker error codes used in replies.
pub mod err {
    pub const UNAVAILABLE: u16 = 3;
    pub const NO_PRIVILEGE: u16 = 9;
    pub const NEEDS_CREDENTIALS: u16 = 18;
    pub const INVALID_LOGIN: u16 = 212;
    /// A lock held by another session ("record in use").
    pub const LOCK_CONFLICT: u16 = 8003;
    pub const FILE_LOCKED: u16 = 300;
    /// "Record modification ID does not match": the record was changed
    /// since this session lost its lock (the code FileMaker Server sends
    /// here is to verify).
    pub const MODIFIED: u16 = 306;
    pub const NO_FILE: u16 = 802;
    /// "Exceeded host's capacity": `--max-clients` reached (SEC-01).
    pub const HOST_FULL: u16 = 812;
}

/// What one TCP connection holds.
pub struct Session {
    /// Lock owner id, unique per connection.
    pub owner: u64,
    /// The connection salt sent in `Connect` (authentication.md §1).
    pub salt: [u8; 16],
    /// The TCP connection this session currently writes to.
    pub outbox: Arc<Outbox>,
    /// Messages for the back channel of the next `Perform` reply.
    pub back: Vec<u8>,
    /// `reply_capacity` of the `Perform` being served: longer downloads
    /// are sent in pieces (containers.md §4).
    pub cap: usize,
    /// The connection id given at `Connect`: its HTTPS uploads are
    /// `UploadTemp_FMS/<id << 32 | n>/` (containers.md §6).
    pub conn: Option<u32>,
    /// The last command the user caused (SEC-01 session timeout).
    pub last: Instant,
    /// Shown in the Admin API's client list (API-03): the peer address,
    /// the computer name and product from `Connect`, when it connected.
    pub peer: String,
    pub machine: String,
    /// The user name FileMaker Pro sent at its last LOGIN.
    pub user: String,
    pub product: String,
    pub since: std::time::SystemTime,
    /// Disconnected by an administrator: ended, not parked, when its TCP
    /// connection goes.
    pub kicked: bool,
    /// The TCP connection that carries the session (`Connection::tcp`), 0
    /// for none, and when it was last heard.
    pub tcp: u64,
    pub heard: Instant,
    /// The other TCP connection that used the session since then, while it
    /// is open.
    pub elsewhere: Option<u64>,
    open: BTreeMap<u32, Open>,
}

#[derive(Default)]
struct Open {
    login: Option<Login>,
    /// Account and password of the login: a server script logs in with
    /// them in its own session (scripts.md §2).
    // ponytail: kept in memory for the session's life, as the host needs
    // them for each Perform Script on Server.
    creds: Option<(String, String)>,
    /// (table, field) that the other hosted files mention, read at the
    /// login (`rights::View`).
    external: BTreeSet<(u32, u32)>,
    /// `UPLOAD_LIST_TO_TEMP` entries (absolute paths) until the commit.
    uploads: Vec<Entry>,
    /// Keys replaced by `UPLOAD_TO_HOST` since their lock: notified at UNLOCK.
    uploaded: Vec<Key>,
    /// A structure item was notified; `[8]` is notified when it is unlocked.
    schema: bool,
    /// Records nodes `[T].[5]` whose values `UPDATE_TABLE` computed:
    /// announced at their UNLOCK.
    computed: Vec<Key>,
    /// Keys whose lock went with the TCP connection, with their
    /// modification count then (`None`: no such node).
    lost: BTreeMap<Key, Option<u64>>,
    /// The node stream being downloaded in pieces, so that they are all
    /// of one state of the file.
    partial: Option<Partial>,
}

/// A key, the stream under it, where its entries start and when its last
/// piece was sent.
type Partial = (Key, Vec<u8>, Vec<usize>, Instant);

/// `[T].[5].[R]` of a table, not an item of a catalogue such as `[4].[5].[L]`.
fn is_record(k: &[Vec<u8>]) -> bool {
    k.len() == 3 && k[1] == [5] && fmp12::path_int(&k[0]).is_some_and(|t| t >= 128)
}

static OWNERS: AtomicU64 = AtomicU64::new(1);

/// A new lock owner, as each session has (Data API sessions too).
pub fn new_owner() -> u64 {
    OWNERS.fetch_add(1, Ordering::Relaxed)
}

impl Session {
    /// The messages of `back` that fit a reply's block; the others follow,
    /// as `Notify` or in the next reply.
    pub fn first_block<'a>(&self, back: &'a [u8]) -> &'a [u8] {
        let first = notify::blocks(back).first().map_or(0, |b| b.len());
        if first < back.len() {
            self.outbox.post(&back[first..]);
        }
        &back[..first]
    }

    pub fn new(salt: [u8; 16]) -> Self {
        Session {
            owner: new_owner(),
            salt,
            outbox: Arc::default(),
            back: Vec::new(),
            cap: 0x10_0000,
            conn: None,
            last: Instant::now(),
            peer: String::new(),
            machine: String::new(),
            user: String::new(),
            product: String::new(),
            since: std::time::SystemTime::now(),
            kicked: false,
            tcp: 0,
            heard: Instant::now(),
            elsewhere: None,
            open: BTreeMap::new(),
        }
    }

    /// The TCP connection is lost: its locks go and uploads not committed
    /// are dropped; logins and subscriptions stay for a reconnection. When
    /// the client is already back on another TCP connection, they all stay.
    pub fn park(&mut self, host: &Host) {
        self.outbox.detach();
        self.tcp = 0;
        if self.elsewhere.is_none() {
            self.drop_locks(host);
        }
    }

    fn drop_locks(&mut self, host: &Host) {
        for f in &host.files {
            let Ok(mut st) = f.lock_store() else { continue };
            if let Some(o) = self.open.get_mut(&f.id) {
                for (k, _) in st.locks.iter().filter(|(_, (o, _))| *o == self.owner) {
                    // The count first lost stands until the key is locked again.
                    o.lost.entry(k.clone()).or_insert_with(|| st.mod_count(k));
                }
            }
            st.locks.retain(|_, (o, _)| *o != self.owner);
        }
        for o in self.open.values_mut() {
            o.uploads.clear();
            o.uploaded.clear();
            o.partial = None;
        }
    }

    /// Drops the downloads in pieces not continued for `age`.
    pub fn drop_pieces(&mut self, age: std::time::Duration) {
        for o in self.open.values_mut() {
            o.partial.take_if(|(.., sent)| sent.elapsed() >= age);
        }
    }

    /// Why this session may not change the structure at `key` now: another
    /// session holds a lock there, or this one lost its lock on the schema
    /// or on the key with a TCP connection and has not locked it again.
    fn structure_refused(&self, st: &store::Store, file: u32, key: &[Vec<u8>]) -> Option<u16> {
        if st.lock_holder(key, 9, self.owner).is_some() {
            return Some(err::LOCK_CONFLICT);
        }
        let covers = |k: &Key| {
            !is_record(k) && (*k == [vec![8]] || key.starts_with(k) || k.starts_with(key))
        };
        let lost = &self.open.get(&file)?.lost;
        lost.keys().any(covers).then_some(err::MODIFIED)
    }

    /// Ends the session.
    pub fn close(&mut self, host: &Host) {
        self.elsewhere = None;
        self.park(host);
        if let Ok(mut subs) = host.subs.lock() {
            subs.retain(|s| s.owner != self.owner);
        }
        if let Ok(mut u) = host.users.lock() {
            u.remove(&self.owner);
        }
        // Uploads the session never named in `UPLOAD_BINARY` (containers.md §6).
        if let Some(id) = self.conn.take() {
            crate::http::remove_uploads(&host.dir, Some(id));
            let who = crate::logs::client(&self.user, &self.machine, &self.peer);
            for (fid, acct) in self.files() {
                if let (Some(f), Some((account, _))) = (host.by_id(fid), acct) {
                    crate::logs::access(
                        98,
                        &format!(
                            "Client \"{who}\" closing database \"{}\" as \"{account}\".",
                            f.name
                        ),
                    );
                }
            }
            crate::logs::access(22, &format!("Client \"{who}\" closing a connection."));
        }
        self.open.clear();
    }

    /// A file is open with an account whose privilege set has "Disconnect
    /// user from server when idle" ([Full Access] never has it).
    pub fn idle_disconnect(&self) -> bool {
        self.open
            .values()
            .filter_map(|o| o.login.as_ref())
            .any(|l| {
                !l.privileges()
                    .allows(fmp12::security::flag::NO_IDLE_DISCONNECT)
            })
    }

    /// The files this session has open: file id, and the account and
    /// privilege set once logged in.
    pub fn files(&self) -> Vec<(u32, Option<(String, String)>)> {
        self.open
            .iter()
            .map(|(id, o)| {
                let who = o.creds.as_ref().zip(o.login.as_ref());
                (
                    *id,
                    who.map(|((a, _), l)| (a.clone(), l.privileges().name.clone())),
                )
            })
            .collect()
    }

    /// Whether this session has `file` open.
    pub fn has_open(&self, file: u32) -> bool {
        self.open.contains_key(&file)
    }

    fn login(&self, file: u32) -> Option<&Login> {
        self.open.get(&file)?.login.as_ref()
    }

    /// What the account of this session does not get of `file`.
    fn view(&self, st: &mut store::Store, file: u32) -> View {
        match self.open.get(&file) {
            Some(o) => View::new(st, o.login.as_ref(), &o.external),
            None => View::default(),
        }
    }

    fn logged_in(&self, file: u32) -> bool {
        self.login(file).is_some()
    }

    fn full_access(&self, file: u32) -> bool {
        self.login(file).is_some_and(Login::full_access)
    }
}

type Login = fmp12::security::Session;

/// The fonts of a file: the catalogue `[25].[1]`, the fonts under `[25].[5]`.
/// FileMaker Pro adds the ones it lacks for any account that writes in it;
/// refused, it says nothing and styles the text with a font number that
/// the file gives to another font (observed).
fn fonts(node: u8) -> Key {
    vec![vec![25], vec![node]]
}

/// The account may create or edit records of some table.
fn may_write(st: &store::Store, login: Option<&Login>) -> bool {
    let Some(set) = login.map(Login::privileges) else {
        return false;
    };
    let tables = fmp12::schema::tables(&st.file).unwrap_or_default();
    let mut of = tables.iter().map(|t| set.table(t.id));
    of.any(|a| a.create != Level::No || a.edit != Level::No)
}

/// `new`, a font catalogue, still lists all the fonts of the file's.
fn keeps_fonts(st: &store::Store, new: &[Entry]) -> bool {
    let list = fonts(1);
    let mut old = st.entries.iter().filter(|e| e.path.starts_with(&list));
    old.all(|e| e.path.len() == list.len() || new.contains(e))
}

const CREATE: fn(&RecordAccess) -> Level = |a| a.create;
const EDIT: fn(&RecordAccess) -> Level = |a| a.edit;
const DELETE: fn(&RecordAccess) -> Level = |a| a.delete;

/// Whether the account may do one of `actions` on records of `table`, and
/// change `fields` there. The host does not rely on the client for this
/// (what FileMaker Pro and FileMaker Server check is to verify). An action
/// limited by a calculation passes.
// ponytail: limiting calculations are not evaluated; that needs the
// record's values at each command. Reads: `rights::View`.
fn may(
    st: &store::Store,
    login: Option<&Login>,
    table: &[u8],
    actions: &[fn(&RecordAccess) -> Level],
    fields: &BTreeSet<u32>,
) -> bool {
    let Some(l) = login else { return false };
    if l.full_access() {
        return true;
    }
    // Only a base table holds records: no other node of the file.
    let Some(t) = fmp12::save::key_int(table).filter(|_| st.table_keys.contains(table)) else {
        return false;
    };
    let set = l.privileges();
    let access = set.table(t);
    let allowed = actions.iter().any(|a| a(&access) != Level::No)
        && fields.iter().all(|&f| set.field(t, f) == MODIFIABLE);
    // A client running a script set to run with full access privileges is
    // taken to send the script's changes as the account's own (to verify).
    allowed || st.elevated.iter().any(|&id| set.script(id) != NO_ACCESS)
}

/// A field whose value can change without the user typing it, in a new
/// record or in one the file has: the account needs no right on it. The
/// value itself is not checked.
pub(crate) fn enters_itself(f: &fmp12::schema::Field, new: bool) -> bool {
    use fmp12::schema::AutoStamp::*;
    f.kind() != fmp12::schema::FieldKind::Normal
        || f.auto_lookup()
        || f.auto_calculation()
        || f.auto_last_visited()
        || match f.auto_stamp() {
            Some(
                ModificationDate
                | ModificationTime
                | ModificationTimestamp
                | ModificationName
                | ModificationAccountName,
            ) => true,
            stamp => new && (stamp.is_some() || f.auto_serial() || f.auto_constant()),
        }
}

/// The error-information block left in upload and commit replies
/// (commands.md §1.3) followed by its trailing octet.
const DONE: [u8; 23] = {
    let mut b = [0u8; 23];
    b[20] = 0xff;
    b[21] = 0xff;
    b
};

/// FileMaker network access: the account's set has `fmapp`, or the file
/// shares `fmapp` with all users (key 02 = `01 00`; with `01 01` only the
/// listed sets have it).
fn has_fmapp(st: &store::Store, s: &fmp12::security::Session) -> bool {
    s.extended().iter().any(|k| k.eq_ignore_ascii_case("fmapp"))
        || st
            .security
            .extended
            .iter()
            .filter(|e| e.keyword.eq_ignore_ascii_case("fmapp"))
            .any(|e| {
                let at = [vec![23], vec![3], vec![5], fmp12::save::path_elem(e.id)];
                st.value(&at, 2).as_deref() == Some(&[1, 0][..])
            })
}

/// The account name FileMaker Pro sends for "Sign in as Guest": the
/// guest account's stored name (live session on basecraft-server).
const GUEST: &str = "[\u{e002}]";

/// A login by name and password, or as [Guest] (its own active flag;
/// refused as inactive under `security.denyGuestAndAutoLogin`).
fn sign_in(
    host: &Host,
    sec: &fmp12::security::Security,
    account: &str,
    password: &str,
) -> Result<fmp12::security::Session, LoginError> {
    if account == GUEST {
        if host.deny_guest.load(Ordering::Relaxed) {
            return Err(LoginError::Inactive);
        }
        sec.login_guest()
    } else {
        sec.login(account, password)
    }
}

fn code(e: u16) -> Vec<u8> {
    e.to_be_bytes().to_vec()
}

/// Runs one command frame; returns the reply octets.
pub fn perform(host: &Arc<Host>, s: &mut Session, server: &str, peer: &str, cmd: &[u8]) -> Vec<u8> {
    let Some(h) = stack::header(cmd) else {
        return code(err::UNAVAILABLE);
    };
    let mut p = Pop::new(&cmd[stack::HEADER_LEN..]);
    s.last = Instant::now();
    // A closed file takes no more commands (an administrator closed it).
    let file = host
        .by_id(h.file)
        .filter(|f| f.state() != FileState::Closed);
    let out = match (h.opcode, file) {
        (0x4D, _) => Some(file_list(host, s, server, &mut p)),
        (0x4E, _) => open_file(host, s, server, &mut p),
        (0x50, Some(f)) => login(host, f, s, &mut p),
        (0x3F, Some(f)) => request_notification(host, f, s, &h, &mut p),
        (0x5A | 0x0F, Some(f)) => download(f, s, &h, &mut p),
        (0x52, _) => Some(timestamp()),
        // Not seen in a capture: the layouts are guesses (logged).
        (0x53, Some(f)) => {
            let size = f.lock_store().map_or(0, |st| st.file_size());
            Some(Push::default().u64(size).u16(0).done())
        }
        (0x54, _) => Some(Push::default().u32(0).u16(0).done()),
        (0x66, _) => Some(code(0)),
        (0x3E | 0x41 | 0x42, Some(f)) => {
            unlock(host, f, s, h.opcode, &mut p);
            Some(cmd[..stack::HEADER_LEN].to_vec())
        }
        (0x51, Some(f)) => {
            unlock(host, f, s, 0x41, &mut p);
            s.open.remove(&f.id);
            Some(code(0))
        }
        (op, Some(f)) if s.logged_in(f.id) => match op {
            0x5C => download_list(f, s, &mut p),
            0x58 => upload_binary(f, s, &mut p),
            // `0x55` BUILD_INDEX, before the check of a field validated as
            // unique: a query here builds the index it needs.
            0x55 => Some(code(0)),
            0x57 => adjust_refcount(f, s, &mut p),
            0x61 => verify_container(f, &mut p),
            0x5F => download_file(f, s, &mut p),
            0x56 => query(f, s, &mut p),
            0x59 => compare_mod_counts(f, &mut p),
            0x3C | 0x3D => lock(host, f, s, op, &mut p),
            0x0E => upload_temp(s, &h, &mut p),
            0x0D | 0x5B => upload(f, s, &h, &mut p),
            0x49 => update_table(f, s, &h, &mut p),
            0x46 => commit(host, f, s, &h, &mut p),
            0x67 => Some(Push::default().u32(0x15).done()),
            0x47 => create_record(f, s, &mut p),
            0x48 => next_serial(f, s, &mut p),
            0x1E => perform_script(host, f, s, &h, &mut p),
            _ => None,
        },
        (_, Some(_)) => {
            eprintln!("{peer} command {:#04x} refused: not logged in", h.opcode);
            return code(err::NO_PRIVILEGE);
        }
        _ => None,
    };
    out.unwrap_or_else(|| {
        eprintln!(
            "{peer} command {:#04x} not handled (file {}, stack {} octets)",
            h.opcode,
            h.file,
            cmd.len() - stack::HEADER_LEN
        );
        code(err::UNAVAILABLE)
    })
}

/// `0x4D` (authentication.md §3.1, commands.md §3).
fn file_list(host: &Host, s: &Session, server: &str, p: &mut Pop) -> Vec<u8> {
    let refuse = |e: u16| {
        Push::default()
            .data(&[0x80, 0x40])
            .raw(&[0; 21])
            .text(server)
            .u16(e)
            .done()
    };
    let creds = (|| {
        p.u16()?;
        p.u16()?;
        p.text_raw()?;
        let account = p.text_raw()?;
        if account.is_empty() {
            return None;
        }
        let password = p.text_raw()?;
        let r = |b| auth::recover(b, &auth::HOST_KEY, &s.salt);
        Some((r(account), r(password)))
    })();
    let mut listed = Vec::new();
    // "Filter databases" off: every file, credentials or not.
    if host.list_all_files {
        for f in host.files.iter().filter(|f| f.state() != FileState::Closed) {
            let Ok(st) = f.lock_store() else { continue };
            listed.push((f, st.value(&[vec![2]], 24)));
        }
        return file_list_reply(server, &listed);
    }
    let Some((account, password)) = creds else {
        return refuse(err::NEEDS_CREDENTIALS);
    };
    let mut bad_password = false;
    let mut locked = false;
    for f in host.files.iter().filter(|f| f.state() != FileState::Closed) {
        let Ok(st) = f.lock_store() else { continue };
        // The same lock-out as LOGIN (NET-04): the file list is a door too.
        let lk = Lockout::key(&f.name, &account);
        if host.lockout.locked(&lk) {
            locked = true;
            continue;
        }
        match sign_in(host, &st.security, &account, &password) {
            Ok(sess) => {
                host.lockout.succeeded(&lk);
                if has_fmapp(&st, &sess) {
                    listed.push((f, st.value(&[vec![2]], 24)));
                }
            }
            Err(LoginError::Invalid) if st.security.account_named(&account).is_some() => {
                bad_password = true;
                host.lockout.failed(&lk);
            }
            _ => {}
        }
    }
    if listed.is_empty() && locked && !bad_password {
        eprintln!("  file list: account locked out");
        return refuse(lockout::LOCKED);
    }
    eprintln!("  file list: {} file(s) for this account", listed.len());
    if listed.is_empty() {
        return refuse(if bad_password {
            err::INVALID_LOGIN
        } else {
            err::NO_PRIVILEGE
        });
    }
    file_list_reply(server, &listed)
}

/// The `0x4D` reply listing `listed` (file, `[2]` key 24).
fn file_list_reply(server: &str, listed: &[(&Hosted, Option<Vec<u8>>)]) -> Vec<u8> {
    let kv = |key, data: &[u8]| {
        fmp12::write::encode(&Item::Kv {
            key,
            data: data.to_vec(),
        })
    };
    let mut b = vec![0x80];
    for (i, (f, info)) in listed.iter().enumerate() {
        store::push_code(&fmp12::save::path_elem(i as u32 + 1), &mut b);
        b.push(0x80);
        b.extend(kv(1, &f.id.to_be_bytes()));
        // ponytail: the folder is not sent; FileMaker Server sends its
        // database folder here, shown nowhere in the Hosts dialog.
        let folder = "/";
        let t = fmp12::save::encode_text(folder);
        let sizes = [
            (t.len() as u32).to_be_bytes(),
            (folder.chars().count() as u32).to_be_bytes(),
        ];
        b.extend([0x20, 0x07, 0x80]);
        b.extend(kv(0, &sizes.concat()));
        b.extend(kv(1, &t));
        b.push(0x40);
        b.extend(kv(16, &fmp12::save::encode_text(&f.name)));
        b.extend([0x28, 0x18, 0x18, 0x80]);
        if let Some(info) = info {
            b.extend(kv(24, info));
        }
        b.extend([0x40, 0x40]);
    }
    b.push(0x40);
    Push::default()
        .data(&b)
        .raw(&[0; 20])
        .u8(1)
        .text(server)
        .u16(0)
        .done()
}

/// `0x4E` (commands.md §3).
fn open_file(host: &Host, s: &mut Session, server: &str, p: &mut Pop) -> Option<Vec<u8>> {
    p.u16()?;
    p.text_raw()?;
    let name = p.text()?;
    let f = host
        .by_name(&name)
        .filter(|f| f.state() != FileState::Closed);
    let Some(f) = f else {
        eprintln!("  open {name:?}: no such hosted file");
        return Some(Push::default().text(server).u16(err::NO_FILE).done());
    };
    eprintln!("  open {name:?} -> file id {}", f.id);
    s.open.insert(f.id, Open::default());
    Some(
        Push::default()
            .u64(f.ident)
            .u32(0x00a1_0000)
            .u32(0)
            .u8(0)
            .u16(9)
            .u32(f.id)
            .u8(0)
            .u32(f.open_value)
            .text(server)
            .u16(0)
            .done(),
    )
}

/// `0x50` (authentication.md §3.2).
fn login(host: &Host, f: &Hosted, s: &mut Session, p: &mut Pop) -> Option<Vec<u8>> {
    let refuse = |e: u16| Some(Push::default().u16(9).u8(0).u16(e).done());
    if !s.open.contains_key(&f.id) {
        return refuse(err::INVALID_LOGIN);
    }
    let max = host.max_clients.load(Ordering::Relaxed);
    if max > 0
        && let Ok(u) = host.users.lock()
        && !u.contains_key(&s.owner)
        && u.len() >= max
    {
        eprintln!(
            "  login to {:?} refused: {} clients connected",
            f.name,
            u.len()
        );
        return refuse(err::HOST_FULL);
    }
    let mut st = f.lock_store().ok()?;
    let key = auth::login_key(f.open_value, st.file_value, &s.salt);
    let creds = (|| {
        p.u32()?;
        p.u8()?;
        // The client's user name, then its file path, language, printer
        // and version (commands.md `0x50`).
        let user = p.text()?;
        for _ in 0..4 {
            p.text_raw()?;
        }
        let a = p.text_raw()?;
        let pw = p.text_raw()?;
        let r = |b| auth::recover(b, &key, &s.salt);
        Some((user, r(a), r(pw)))
    })();
    let Some((user, account, password)) = creds else {
        return refuse(err::INVALID_LOGIN);
    };
    // The claimed address is trusted over the tunnel only, whose socket
    // peer is the HTTPS front end; on port 5003 the socket's address stays.
    let (user, address) = tunnel_user(&user);
    if let Some(ip) = address.filter(|_| s.outbox.tunnel()) {
        s.peer = std::net::SocketAddr::new(ip, 0).to_string();
    }
    // Lock-out after repeated failures (NET-04, authentication.md §4.3
    // step 5): a locked account's password is not checked.
    let lk = Lockout::key(&f.name, &account);
    if host.lockout.locked(&lk) {
        eprintln!("  login to {:?} refused: account locked out", f.name);
        return refuse(lockout::LOCKED);
    }
    let result =
        sign_in(host, &st.security, &account, &password).map(|sess| (has_fmapp(&st, &sess), sess));
    let before = s.view(&mut st, f.id);
    drop(st);
    match &result {
        Err(LoginError::Invalid) => {
            if host.lockout.failed(&lk) {
                eprintln!("  login to {:?}: account locked out", f.name);
            }
        }
        Ok(_) => host.lockout.succeeded(&lk),
        Err(_) => {}
    }
    let external = match &result {
        Ok((true, sess)) if !sess.full_access() => mentioned_elsewhere(host, f),
        _ => BTreeSet::new(),
    };
    let open = s.open.entry(f.id).or_default();
    match result {
        Ok((true, sess)) => {
            let (set, id) = (sess.privileges().id, sess.account_id());
            eprintln!("  login to {:?} ok, privilege set {set}", f.name);
            open.login = Some(sess);
            open.external = external;
            // A download begun by another account does not go on.
            open.partial = None;
            open.creds = Some((account.clone(), password.clone()));
            if let Ok(mut u) = host.users.lock() {
                u.insert(s.owner, format!("{user} ({account})"));
            }
            s.user = user.clone();
            crate::logs::access(
                94,
                &format!(
                    "Client \"{}\" opening database \"{}\" as \"{account}\".",
                    crate::logs::client(&s.user, &s.machine, &s.peer),
                    f.name
                ),
            );
            // The client keeps the records it has, without what the account
            // before this one did not get: it must read them again.
            if let Ok(subs) = host.subs.lock() {
                for sub in subs.iter().filter(|x| x.file == f.id && x.owner == s.owner) {
                    for t in before.tables() {
                        let k = [t.clone(), vec![5]];
                        s.back.extend(notify::message(
                            notify::RECORD_EDIT,
                            sub.session,
                            sub.id,
                            &k,
                        ));
                    }
                }
            }
            // The key of the account: FileMaker Pro reads its rights there.
            let id = [fmp12::save::path_elem(id)];
            Some(Push::default().u16(9).key(&id).u16(0).done())
        }
        Ok(_) => {
            eprintln!("  login to {:?} refused: no fmapp", f.name);
            refuse(err::NO_PRIVILEGE)
        }
        Err(LoginError::MustChange) => {
            eprintln!("  login to {:?}: password must change", f.name);
            Some(Push::default().u16(9).u8(1).u8(0).u8(2).u16(211).done())
        }
        Err(e) => {
            eprintln!("  login to {:?} refused ({})", f.name, e.code());
            refuse(e.code() as u16)
        }
    }
}

/// The fields of `f` that the other hosted files mention in relationships,
/// formulas and value lists. One file is locked at a time.
fn mentioned_elsewhere(host: &Host, f: &Hosted) -> BTreeSet<(u32, u32)> {
    let mut out = BTreeSet::new();
    let others = host.files.iter().filter(|o| o.id != f.id);
    for o in others.filter(|o| o.state() != FileState::Closed) {
        let Ok(mut st) = o.lock_store() else { continue };
        let m = st.mentions();
        drop(st);
        out.extend(m.of_file(&f.name));
    }
    out
}

/// Over the HTTPS tunnel the LOGIN user name is followed by U+E000 (the
/// character around the host in `OPEN_FILE`) and the client's own IP
/// address (https-tunnel.md §4): the name, and that address.
fn tunnel_user(text: &str) -> (String, Option<std::net::IpAddr>) {
    match text.split_once('\u{E000}') {
        Some((user, rest)) => (user.to_string(), rest.trim_matches('\u{E000}').parse().ok()),
        None => (text.to_string(), None),
    }
}

/// `0x5A` / `0x0F`. Before a login only the file information `[2]` and
/// `[23].[1].[1]` are served (what FileMaker Pro reads to log in).
/// A node whose stream does not fit `reply_capacity` goes in pieces that
/// end between entries; the 18-octet position in the reply's
/// error-information block comes back in the next request
/// (containers.md §4).
fn download(f: &Hosted, s: &mut Session, h: &Header, p: &mut Pop) -> Option<Vec<u8>> {
    let key = p.key()?;
    p.u8();
    let from = p.raw(22).map_or(0, resume_at);
    // `[2]` and its values (`[2].[254]`, read again when a client resumes
    // after a lost connection), `[23].[1].[1]`.
    let public = key.first() == Some(&vec![2]) || key == [vec![23], vec![1], vec![1]];
    let begun = match s.open.get_mut(&h.file) {
        Some(o) if from > 0 => o.partial.take_if(|(k, ..)| *k == key),
        _ => None,
    };
    let found = match begun {
        Some((_, b, marks, _)) => Found::Node(b, marks),
        None if s.logged_in(h.file) || public => {
            let mut st = f.lock_store().ok()?;
            let view = s.view(&mut st, h.file);
            st.download_as(&key, &view)
        }
        None => Found::Missing,
    };
    let mut more = false;
    let mut r = Push::default();
    match &found {
        Found::Node(b, marks) => {
            let (piece, next) = piece(b, marks, from, room(s.cap));
            let mut pos = [0u8; 21];
            if let Some(n) = next {
                // FileMaker Server's position has two 8-octet halves and
                // ends `00 01`; the offset goes in both halves.
                pos[..8].copy_from_slice(&(n as u64).to_be_bytes());
                pos[8..16].copy_from_slice(&(n as u64).to_be_bytes());
                pos[17] = 1;
                more = true;
            }
            r.data(piece).raw(&pos).u8(2).u16(0)
        }
        Found::Value(v) => r.raw(&DONE).raw(v).u16(v.len() as u16).u8(1).u16(0),
        Found::Missing => r.raw(&DONE[..22]).raw(&[0; 6]),
    };
    // `0x0F` DOWNLOAD_FROM_HOST: the same reply without the u16 error
    // (schema.md §3; confirmed for a node).
    if h.opcode == 0x0F {
        r.0.truncate(r.0.len() - 2);
    }
    let size = match &found {
        Found::Node(b, _) | Found::Value(b) => b.len(),
        Found::Missing => 0,
    };
    eprintln!("  download {} from {from} -> {size} octets", show(&key));
    let reply = r.done();
    if let (true, Found::Node(b, marks), Some(o)) = (more, found, s.open.get_mut(&h.file)) {
        o.partial = Some((key, b, marks, Instant::now()));
    }
    Some(reply)
}

/// Room for a piece of a long download: the reply's capacity, but no
/// more than the 1 MiB a command stack may hold (interfaces.md §2.2: a
/// larger reply made FileMaker Pro report a lack of memory), less the
/// reply's own fields.
fn room(cap: usize) -> usize {
    cap.min(0x10_0000).saturating_sub(512)
}

/// Where a continued download resumes: the reply's position block (its
/// first 8 octets: the offset in the stream) comes back at octets 4 to 22
/// of the request's error-information block; `ff ff` at its end means
/// the start.
fn resume_at(b: &[u8]) -> usize {
    if b[20..] == [0xff, 0xff] {
        return 0;
    }
    let mut o = [0u8; 8];
    o.copy_from_slice(&b[4..12]);
    usize::try_from(u64::from_be_bytes(o)).unwrap_or(0)
}

/// The part of `b` from `from` that fits `room`, cut where an entry
/// starts (`marks`), and the offset of the rest, if any.
fn piece<'a>(b: &'a [u8], marks: &[usize], from: usize, room: usize) -> (&'a [u8], Option<usize>) {
    let from = from.min(b.len());
    if b.len() - from <= room {
        return (&b[from..], None);
    }
    let end = marks
        .iter()
        .copied()
        .filter(|&m| m > from && m - from <= room)
        .max()
        // An entry larger than the room: cut inside it.
        .unwrap_or(from + room);
    (&b[from..end], Some(end))
}

/// `0x5C`: records of a node, by id (kind 0), or the values of a node
/// that a list of keys names (kind 1: a stored container's streams
/// without its data, containers.md §3).
fn download_list(f: &Hosted, s: &Session, p: &mut Pop) -> Option<Vec<u8>> {
    let kind = p.u8()?;
    let base = p.key()?;
    p.u8()?;
    let list = p.block()?;
    store::check_stream(&[], list).ok()?;
    let mut st = f.lock_store().ok()?;
    let view = s.view(&mut st, f.id);
    let b = if kind == 1 {
        let keys = store::parse_stream(&[], list).ok()?;
        crate::containers::select(&st.entries, &base, &keys, &view)
    } else {
        let ids = store::ids_in([list]);
        st.download_list(&base, &ids, &view)
    };
    eprintln!(
        "  download list {} kind {kind} -> {} octets",
        show(&base),
        b.len()
    );
    Some(Push::default().data(&b).raw(&[0; 21]).done())
}

/// `0x58` UPLOAD_BINARY (containers.md §2): from the top, 16 octets
/// (zero), the open-storage folder as a text, the field key, the table
/// key, u8, the error-information block and the container's stream. The
/// reply names the container's id in the table's store.
fn upload_binary(f: &Hosted, s: &Session, p: &mut Pop) -> Option<Vec<u8>> {
    p.raw(16)?;
    let folder = p.text()?;
    let field = fmp12::path_int(p.key()?.first()?)?;
    let table = p.key()?.into_iter().next()?;
    p.u8()?;
    let item = store::parse_stream(&[], p.block()?).ok()?;
    let Some(mut st) = f.lock_for_write() else {
        return Some(code(err::FILE_LOCKED));
    };
    // Whether the record is new is not known here: the commit judges.
    let own = fmp12::save::key_int(&table)
        .and_then(|t| st.field(t, field))
        .is_some_and(|d| enters_itself(&d, true));
    let fields = if own { [].into() } else { [field].into() };
    if !may(&st, s.login(f.id), &table, &[CREATE, EDIT], &fields) {
        eprintln!("  container of field {field} refused: privileges");
        return Some(code(err::NO_PRIVILEGE));
    }
    match st.upload_binary(&table, field, &folder, &item, s.conn) {
        Ok((id, again)) => {
            let note = if again { " (stored already)" } else { "" };
            eprintln!("  container of field {field} -> id {id}{note}");
            let e = if again {
                crate::containers::ALREADY_STORED
            } else {
                0
            };
            let id = [fmp12::save::path_elem(id)];
            Some(Push::default().raw(&DONE).u32(0).key(&id).u16(e).done())
        }
        Err(e) => {
            eprintln!("  container of field {field} refused: {e}");
            Some(code(err::FILE_LOCKED))
        }
    }
}

/// `0x57` ADJUST_REFCOUNT: i32 change on top, the stored container's key;
/// the reply is the new use count (containers.md §2).
fn adjust_refcount(f: &Hosted, s: &Session, p: &mut Pop) -> Option<Vec<u8>> {
    let delta = p.u32()? as i32;
    let key = p.key()?;
    let n = match f.lock_for_write() {
        Some(mut st) => {
            let acts = [CREATE, EDIT, DELETE];
            if !may(&st, s.login(f.id), key.first()?, &acts, &[].into()) {
                eprintln!("  use count of {} refused: privileges", show(&key));
                return Some(code(err::NO_PRIVILEGE));
            }
            st.adjust_refcount(&key, delta)
        }
        None => Err("file not open".into()),
    };
    eprintln!("  use count of {} {delta:+} -> {n:?}", show(&key));
    Some(Push::default().u32(n.unwrap_or(0)).done())
}

/// `0x61` VERIFY_CONTAINER: u8, the container id, the table key.
fn verify_container(f: &Hosted, p: &mut Pop) -> Option<Vec<u8>> {
    p.u8()?;
    let id = p.key()?.into_iter().next()?;
    let table = p.key()?.into_iter().next()?;
    Some(code(f.lock_store().ok()?.container_kind(&table, &id)))
}

/// `0x5F` DOWNLOAD_FILE (containers.md §5): from the top, u32 largest
/// size, u32, u64 offset, the folder (components ended by U+E000), the
/// file name, its MD5 in hex, the table key, the container id. The reply
/// is the octets, their u32 count and u16 error 0.
fn download_file(f: &Hosted, s: &Session, p: &mut Pop) -> Option<Vec<u8>> {
    let max = p.u32()? as usize;
    p.u32()?;
    let offset = p.u64()?;
    let folder = p.text()?.replace('\u{E000}', "/");
    let name = p.text()?;
    let mut st = f.lock_store().ok()?;
    let view = s.view(&mut st, f.id);
    if view.hides_items() {
        // The file must be the one of the container the request names.
        p.text()?;
        let table = p.key()?.into_iter().next()?;
        let id = p.key()?.into_iter().next()?;
        let item = vec![table.clone(), vec![31], vec![5], id.clone()];
        if view.hides_item(&table, &id) || !st.is_external_of(&item, &folder, &name) {
            eprintln!("  file {folder}{name} refused: privileges");
            return Some(code(err::NO_PRIVILEGE));
        }
    }
    match st.read_external(&folder, &name, offset, max) {
        Ok(b) => {
            eprintln!("  file {folder}{name} from {offset} -> {} octets", b.len());
            Some(Push::default().raw(&b).u32(b.len() as u32).u16(0).done())
        }
        Err(e) => {
            eprintln!("  file {folder}{name}: {e}");
            Some(code(err::UNAVAILABLE))
        }
    }
}

/// `0x56`: a query program (find.md); the reply is its node `[3]`. Steps
/// that change the file's structure: full access only, but for fonts new to
/// the file from an account that writes records.
fn query(f: &Hosted, s: &Session, p: &mut Pop) -> Option<Vec<u8>> {
    p.u8()?;
    let program = store::parse_stream(&[], p.block()?).ok()?;
    if std::env::var_os("BASECRAFT_LOG_QUERIES").is_some() {
        for e in &program {
            eprintln!("    {} {:02x?}", show(&e.path), e.item);
        }
    }
    let changes = crate::find::changes(&program);
    let full = s.full_access(f.id);
    let new_fonts = || {
        let st = f.lock_store().ok()?;
        let new = |c: &Vec<u8>| {
            let k = [&fonts(5)[..], std::slice::from_ref(c)].concat();
            !st.entries.iter().any(|e| e.path.starts_with(&k))
        };
        let ok = |(k, ids): &(Key, BTreeSet<Vec<u8>>)| *k == fonts(5) && ids.iter().all(new);
        Some(!changes.is_empty() && changes.iter().all(ok) && may_write(&st, s.login(f.id)))
    };
    // No node of a file is that deep; each entry is copied under it.
    if changes.iter().any(|(k, _)| k.len() > 16)
        || !full && crate::find::changes_structure(&program) && new_fonts() != Some(true)
    {
        eprintln!("  query refused: it changes the structure");
        return Some(code(err::NO_PRIVILEGE));
    }
    let b = if changes.is_empty() {
        let mut st = f.lock_store().ok()?;
        let view = s.view(&mut st, f.id);
        st.query_as(&program, &view)?
    } else {
        let Some(mut st) = f.lock_for_write() else {
            return Some(code(err::FILE_LOCKED));
        };
        for (dest, children) in changes {
            for c in children {
                let k = [&dest[..], &[c]].concat();
                if let Some(e) = s.structure_refused(&st, f.id, &k) {
                    eprintln!("  query insert of {} refused: {e}", show(&k));
                    return Some(code(e));
                }
            }
        }
        let view = s.view(&mut st, f.id);
        st.query_as(&program, &view)?
    };
    eprintln!("  query -> {}", brief(&b));
    Some(Push::default().data(&b).raw(&[0; 19]).done())
}

/// A reply for the log: in full when short, else its size and first octets.
fn brief(b: &[u8]) -> String {
    match b.len() {
        0..=32 => format!("{b:02x?}"),
        n => format!("{n} octets {:02x?}...", &b[..16]),
    }
}

/// `0x52`: a length-prefixed timestamp key (UTC), its size on top.
fn timestamp() -> Vec<u8> {
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_micros() as i128);
    // Microseconds from 0001-01-01 to 1970-01-01.
    let whole = unix - unix % 1_000_000;
    let k = fmstore::index::timestamp_key(whole + 62_135_596_800_000_000);
    Push::default()
        .u8(k.len() as u8)
        .raw(&k)
        .u8(k.len() as u8 + 1)
        .done()
}

/// `0x3C` LOCK and `0x3D` LOCK_UPGRADE on one key. Locks conflict along
/// the key's path as well (intent locks on ancestors, `Store::lock_holder`).
fn lock(host: &Host, f: &Hosted, s: &mut Session, op: u8, p: &mut Pop) -> Option<Vec<u8>> {
    let mut ty = p.u16()?;
    if op == 0x3D {
        ty = p.u16()?;
    }
    p.u32()?;
    p.u32()?;
    if op == 0x3C {
        p.u32()?;
    }
    let key = p.key()?;
    let record = p.u8().unwrap_or(0) == 1;
    let mut st = f.lock_store().ok()?;
    if f.state() == FileState::Paused && ty >= 9 {
        return Some(code(err::FILE_LOCKED));
    }
    if let Some(o) = st.lock_holder(&key, ty, s.owner) {
        let holder = host.users.lock().ok().and_then(|u| u.get(&o).cloned());
        let holder = holder.unwrap_or_default();
        eprintln!("  lock {} type {ty}: held by {holder:?}", show(&key));
        // commands.md `0x3C`: FileMaker Pro names the holder in its message.
        return Some(
            Push::default()
                .u8(0)
                .text(&holder)
                .u16(err::LOCK_CONFLICT)
                .done(),
        );
    }
    st.locks.insert(key.clone(), (s.owner, ty));
    // The client gets the record's present count with the lock, or reads
    // the item again; an upgrade tells it nothing.
    if let (0x3C, Some(o)) = (op, s.open.get_mut(&f.id)) {
        o.lost.remove(&key);
    }
    eprintln!("  lock {} type {ty}", show(&key));
    if op == 0x3D || !record {
        return Some(code(0));
    }
    // An item lock also returns the item's modification count (key 252)
    // when it exists.
    if !st.entries.iter().any(|e| e.path.starts_with(&key)) {
        return Some(vec![0; 3]);
    }
    let count = st
        .value(&key, 252)
        .and_then(|v| fmp12::save::read_len_int(&v))
        .unwrap_or(0);
    Some(
        Push::default()
            .raw(&fmp12::save::len_int(count))
            .u8(2)
            .u16(0)
            .done(),
    )
}

/// `0x3E` UNLOCK (one key, or all of the file's when the key is empty),
/// `0x41` KILL_ALL_LOCKS, `0x42` LOCK_FINISHED.
fn unlock(host: &Host, f: &Hosted, s: &mut Session, op: u8, p: &mut Pop) {
    let key = (|| {
        p.u16()?;
        p.u32()?;
        p.u32()?;
        p.key()
    })();
    let Ok(mut st) = f.lock_store() else { return };
    // The client is done with a structure item whose lock was lost.
    if let (0x3E | 0x41, Some(o)) = (op, s.open.get_mut(&f.id)) {
        let one = key.as_ref().filter(|k| op == 0x3E && !k.is_empty());
        o.lost
            .retain(|k, _| is_record(k) || one.is_some_and(|u| u != k));
    }
    match (op, key) {
        (0x42, _) => {}
        (0x3E, Some(k)) if !k.is_empty() => {
            if st.locks.get(&k).is_some_and(|(o, _)| *o == s.owner) {
                st.locks.remove(&k);
            }
            drop(st);
            notify_unlock(host, f, s, &k);
        }
        _ => st.locks.retain(|_, (o, _)| *o != s.owner),
    }
}

/// `0x0E`: entries kept for the session until `COMMIT_RECORDS`.
fn upload_temp(s: &mut Session, h: &Header, p: &mut Pop) -> Option<Vec<u8>> {
    let key = p.key()?;
    p.u32()?;
    let new = store::parse_stream(&key, p.block()?).ok()?;
    let open = s.open.get_mut(&h.file)?;
    let records: BTreeSet<Key> = new
        .iter()
        .filter_map(|e| e.path.get(..=key.len()).map(<[_]>::to_vec))
        .collect();
    open.uploads
        .retain(|e| !records.iter().any(|r| e.path.starts_with(r)));
    eprintln!("  upload {} entries under {}", new.len(), show(&key));
    open.uploads.extend(new);
    Some(DONE.to_vec())
}

/// `0x0D` UPLOAD_TO_HOST and `0x5B` UPLOAD_WITH_LOCK (schema.md §2): from
/// the top, the key, u8 kind (low 7 bits: 0 delete, 1 set a value, 2
/// replace a sub-tree), u16 length and the value, then a second key
/// (empty), u16 `ff ff`, 16 zero octets, u32 length and the stream.
/// Structure changes: full access only, but for a font added to the list.
fn upload(f: &Hosted, s: &mut Session, h: &Header, p: &mut Pop) -> Option<Vec<u8>> {
    let full = s.full_access(h.file);
    let key = p.key()?;
    let kind = p.u8()? & 0x7F;
    if !full && (key != fonts(1) || kind != 2) {
        eprintln!("  upload to {} refused: privileges", show(&key));
        return Some(code(err::NO_PRIVILEGE));
    }
    let n = p.u16()?;
    let value = p.raw(usize::from(n))?.to_vec();
    p.key()?;
    let op = match kind {
        0 => Upload::Delete,
        1 => Upload::Put(value),
        2 => Upload::Replace(store::parse_stream(&key, p.block()?).ok()?),
        k => {
            eprintln!("  upload to {}: kind {k} unknown", show(&key));
            return Some(code(err::UNAVAILABLE));
        }
    };
    let Some(mut st) = f.lock_for_write() else {
        return Some(code(err::FILE_LOCKED));
    };
    if let (false, Upload::Replace(new)) = (full, &op)
        && !(may_write(&st, s.login(h.file)) && keeps_fonts(&st, new))
    {
        eprintln!("  upload to {} refused: privileges", show(&key));
        return Some(code(err::NO_PRIVILEGE));
    }
    if let Some(e) = s.structure_refused(&st, h.file, &key) {
        eprintln!("  upload to {} refused: {e}", show(&key));
        return Some(code(e));
    }
    if let Err(e) = st.upload(&key, op) {
        eprintln!("  upload to {} refused: {e}", show(&key));
        return Some(code(err::FILE_LOCKED));
    }
    eprintln!("  saved {} (kind {kind})", show(&key));
    drop(st);
    // A sub-tree replaced or removed is announced when its lock goes.
    if let (Some(o), 0 | 2) = (s.open.get_mut(&h.file), kind) {
        o.uploaded.push(key);
    }
    // `0x5B` answers with two more zero octets (confirmed).
    let more: &[u8] = if h.opcode == 0x5B { &[0, 0] } else { &[] };
    Some([&DONE[..], more].concat())
}

/// `0x59` COMPARE_MOD_COUNTS (schema.md §3): from the top, u32 file id,
/// u8 0, the error block and the stream of the client's cached counts;
/// the reply lists the ones that changed.
fn compare_mod_counts(f: &Hosted, p: &mut Pop) -> Option<Vec<u8>> {
    p.u32()?;
    p.u8()?;
    let cached = store::parse_stream(&[], p.block()?).ok()?;
    let b = f.lock_store().ok()?.stale(&cached);
    eprintln!("  compare mod counts -> {} octets", b.len());
    Some(Push::default().data(&b).raw(&[0; 19]).done())
}

/// `0x49` UPDATE_TABLE: the table key; the reply is empty (schema.md §4).
/// It ends a structure change: full access only, as the uploads it follows.
fn update_table(f: &Hosted, s: &mut Session, h: &Header, p: &mut Pop) -> Option<Vec<u8>> {
    if !s.full_access(h.file) {
        return Some(code(err::NO_PRIVILEGE));
    }
    let table = p.key()?.into_iter().next()?;
    let Some(mut st) = f.lock_for_write() else {
        return Some(code(err::FILE_LOCKED));
    };
    // It carries out what the field catalogue lists.
    if let Some(e) = s.structure_refused(&st, h.file, &[table.clone(), vec![3]]) {
        eprintln!("  update of table {} refused: {e}", show(&[table]));
        return Some(code(e));
    }
    match st.update_table(&table) {
        Ok(computed) => {
            eprintln!("  table {} updated", show(std::slice::from_ref(&table)));
            if let (true, Some(o)) = (computed, s.open.get_mut(&h.file)) {
                o.computed.push(vec![table, vec![5]]);
            }
            Some(Vec::new())
        }
        Err(e) => {
            eprintln!("  update of table {} refused: {e}", show(&[table]));
            Some(code(err::FILE_LOCKED))
        }
    }
}

/// `0x46`: the changed records, as `[T].[5]` key R = 1 (new) or 3
/// (deleted), or `[T].[5].[R]` with the set of changed fields.
fn commit(host: &Host, f: &Hosted, s: &mut Session, h: &Header, p: &mut Pop) -> Option<Vec<u8>> {
    p.u32()?;
    p.u16()?;
    let list = store::parse_stream(&[], p.block()?).ok()?;
    let (changes, codes): (Vec<Change>, Vec<u32>) = listed(&list)?.into_iter().unzip();
    // Only tables hold records.
    if changes
        .iter()
        .any(|c| fmp12::path_int(&c.table).is_none_or(|t| t < 128))
    {
        eprintln!("  commit refused: {changes:?} is not of a table");
        return Some(code(err::NO_PRIVILEGE));
    }
    let open = s.open.get_mut(&h.file)?;
    let Some(mut st) = f.lock_for_write() else {
        eprintln!("  commit refused: file paused");
        return Some(code(err::FILE_LOCKED));
    };
    // FileMaker Pro locks a record at the first keystroke only: after a
    // lost connection it may commit a record that another session has
    // locked or changed since.
    for c in &changes {
        let rec = vec![c.table.clone(), vec![5], fmp12::save::path_elem(c.record)];
        let e = if st.lock_holder(&rec, 9, s.owner).is_some() {
            err::LOCK_CONFLICT
        } else if open
            .lost
            .get(&rec)
            .is_some_and(|n| *n != st.mod_count(&rec))
        {
            err::MODIFIED
        } else {
            continue;
        };
        eprintln!("  commit of {} refused: {e}", show(&rec));
        open.uploads.retain(|e| !e.path.starts_with(&rec));
        return Some(code(e));
    }
    let t = std::time::Instant::now();
    let l = open.login.as_ref();
    let view = View::new(&mut st, l, &open.external);
    for c in changes.iter().filter(|c| !c.delete) {
        let rec = vec![c.table.clone(), vec![5], fmp12::save::path_elem(c.record)];
        let node = list.iter().filter(|e| e.path == rec);
        let changed = store::ids_in(node.map(|e| e.item.as_slice()));
        rights::keep_unsent(&st, &mut open.uploads, &rec, &changed, &view, l);
    }
    let full = l.is_some_and(Login::full_access);
    let tables = if full {
        Vec::new()
    } else {
        fmp12::schema::tables(&st.file).ok()?
    };
    // Judged by what the file holds, not by what the list says.
    let allowed = |c: &Change| {
        if c.delete || full {
            return may(&st, l, &c.table, &[DELETE], &[].into());
        }
        let t = fmp12::save::key_int(&c.table);
        let Some(t) = tables.iter().find(|x| Some(x.id) == t) else {
            return false;
        };
        let rec = [c.table.clone(), vec![5], fmp12::save::path_elem(c.record)];
        let (exists, mut fields) = st.changed_fields(&open.uploads, &rec, &t.fields);
        fields.retain(|f| !enters_itself(&t.fields[f], !exists));
        if exists {
            return may(&st, l, &c.table, &[EDIT], &fields);
        }
        // Duplicate Record copies the fields the account may not modify. A
        // hidden one is refused: the answer would tell a guess was right.
        may(&st, l, &c.table, &[CREATE], &fields) || {
            fields.retain(|f| view.hides(&c.table, *f) || !st.copied(&open.uploads, &rec, *f));
            may(&st, l, &c.table, &[CREATE], &fields)
        }
    };
    let refused = !changes.iter().all(allowed);
    let result = if refused {
        Err("the account's privileges do not allow it".into())
    } else {
        st.commit(&open.uploads, &changes)
    };
    let took = t.elapsed();
    let recs: Vec<Key> = changes
        .iter()
        .map(|c| vec![c.table.clone(), vec![5], fmp12::save::path_elem(c.record)])
        .collect();
    open.uploads
        .retain(|e| !recs.iter().any(|r| e.path.starts_with(r)));
    // The commit releases the record locks (commands.md §2).
    st.locks
        .retain(|k, (o, _)| *o != s.owner || !recs.contains(k));
    if result.is_ok() {
        open.lost.retain(|k, _| !recs.contains(k));
    }
    match result {
        Ok(()) => {
            eprintln!("  commit {changes:?}: saved in {took:?}");
            drop(st);
            for (code, key) in codes.into_iter().zip(&recs) {
                host.notify(f.id, s.owner, |sub| {
                    notify::message(code, sub.session, sub.id, key)
                });
            }
            Some(DONE.to_vec())
        }
        Err(e) => {
            eprintln!("  commit {changes:?} refused: {e}");
            Some(code(if refused {
                err::NO_PRIVILEGE
            } else {
                err::FILE_LOCKED
            }))
        }
    }
}

/// The records a `COMMIT_RECORDS` list names, with their notification:
/// `[T].[5]` key R = 1 (new) or 3 (deleted), or `[T].[5].[R]` (edited).
/// R is a key number: 2 octets past 127, 3 past 16 511.
fn listed(list: &[Entry]) -> Option<Vec<(Change, u32)>> {
    let mut out = Vec::new();
    for e in list {
        let int = |i: usize| e.path.get(i).and_then(|c| fmp12::save::key_int(c));
        if int(1) != Some(5) || e.item == [0x80] {
            continue;
        }
        let (record, what) = match e.path.len() {
            2 => match fmstore::stream::decode(&e.item).ok()?.as_slice() {
                [i] => match &i.event {
                    fmstore::stream::Event::Value { key, value, .. } => {
                        let what = if *value == [3] {
                            notify::RECORD_DELETE
                        } else {
                            notify::RECORD_NEW
                        };
                        (fmp12::save::key_int(key)?, what)
                    }
                    _ => continue,
                },
                _ => continue,
            },
            // A container field's change is listed under its own
            // sub-node `[T].[5].[R].[F]` (containers.md §5).
            n if n >= 3 => (int(2)?, notify::RECORD_EDIT),
            _ => continue,
        };
        if out
            .iter()
            .any(|(c, _): &(Change, u32)| c.table == e.path[0] && c.record == record)
        {
            continue;
        }
        let change = Change {
            table: e.path[0].clone(),
            record,
            delete: what == notify::RECORD_DELETE,
        };
        out.push((change, what));
    }
    Some(out)
}

/// `0x3F`: the session watches the file; its subscription id is on top
/// (notifications.md §2).
fn request_notification(
    host: &Host,
    f: &Hosted,
    s: &Session,
    h: &Header,
    p: &mut Pop,
) -> Option<Vec<u8>> {
    let id = p.u32()? as i32;
    let mut subs = host.subs.lock().ok()?;
    subs.retain(|x| x.owner != s.owner || x.file != f.id);
    subs.push(notify::Sub {
        file: f.id,
        owner: s.owner,
        session: h.session,
        id,
        outbox: s.outbox.clone(),
    });
    Some(code(0))
}

/// Structure changes are announced when their lock goes: each key replaced
/// under the lock, then `[8]` (notifications.md §3).
fn notify_unlock(host: &Host, f: &Hosted, s: &mut Session, k: &Key) {
    let Some(o) = s.open.get_mut(&f.id) else {
        return;
    };
    // Record values computed by `UPDATE_TABLE`: `0x201` on the table's
    // records node, to the session itself in this reply's back channel
    // (schema.md §4), and to the others.
    if o.computed.contains(k) {
        o.computed.retain(|u| u != k);
        if let Ok(subs) = host.subs.lock() {
            for sub in subs.iter().filter(|x| x.file == f.id && x.owner == s.owner) {
                s.back
                    .extend(notify::message(notify::RECORD_EDIT, sub.session, sub.id, k));
            }
        }
        host.notify(f.id, s.owner, |sub| {
            notify::message(notify::RECORD_EDIT, sub.session, sub.id, k)
        });
        return;
    }
    let code = if o.uploaded.contains(k) {
        o.uploaded.retain(|u| u != k);
        o.schema = true;
        notify::ITEM
    } else if *k == [vec![8]] && o.schema {
        o.schema = false;
        notify::SCHEMA
    } else {
        return;
    };
    host.notify(f.id, s.owner, |sub| {
        notify::message(code, sub.session, sub.id, k)
    });
}

/// `0x1E` PERFORM_SCRIPT_ON_SERVER (scripts.md): the script runs in a
/// session of its own. With "wait for completion" the reply carries its
/// result and last error, and the back channel the changes it made and
/// the end-of-script message; without it the reply is empty and they come
/// as a `Notify` once the script ends.
fn perform_script(
    host: &Arc<Host>,
    f: &Hosted,
    s: &mut Session,
    h: &Header,
    p: &mut Pop,
) -> Option<Vec<u8>> {
    let req = crate::scripts::request(p)?;
    let wait = req.wait;
    let (account, password) = s.open.get(&h.file)?.creds.clone()?;
    eprintln!(
        "  perform script {} on server, parameter of {} characters, wait {}",
        req.script,
        req.parameter.chars().count(),
        req.wait
    );
    if f.state() == FileState::Paused {
        return Some(code(err::FILE_LOCKED));
    }
    let owner = s.owner;
    let run = move |host: &Host, f: &Hosted| {
        // `general.maxPSOS` (ADM-01): past it the script does not run and
        // its last error is 812, "Exceeded host's capacity".
        let Some(_counted) = host.start_psos() else {
            eprintln!("  perform script on server refused: maxPSOS reached");
            return Some(crate::scripts::Ran {
                error: u32::from(err::HOST_FULL),
                ..Default::default()
            });
        };
        let ran = crate::scripts::run(f, owner, &account, &password, &req);
        eprintln!(
            "  server script {} ended: error {}, result of {} characters, {} record(s) changed",
            req.script,
            ran.error,
            ran.result.chars().count(),
            ran.changes.len()
        );
        for (c, k) in &ran.changes {
            host.notify(f.id, owner, |sub| {
                notify::message(*c, sub.session, sub.id, k)
            });
        }
        Some(ran)
    };
    // The caller's own messages: the changes, then the end of the script.
    let mine =
        move |host: &Host, ran: &crate::scripts::Ran, file: u32| -> Vec<(Arc<Outbox>, Vec<u8>)> {
            let Ok(subs) = host.subs.lock() else {
                return Vec::new();
            };
            subs.iter()
                .filter(|x| x.file == file && x.owner == owner)
                .map(|sub| {
                    let mut b = Vec::new();
                    for (c, k) in &ran.changes {
                        b.extend(notify::message(*c, sub.session, sub.id, k));
                    }
                    b.extend(notify::message(
                        crate::scripts::SCRIPT_DONE,
                        sub.session,
                        sub.id,
                        &[],
                    ));
                    (sub.outbox.clone(), b)
                })
                .collect()
        };
    if wait {
        let ran = run(host, f)?;
        for (_, b) in mine(host, &ran, f.id) {
            s.back.extend(b);
        }
        return Some(
            Push::default()
                .u32(0)
                .text(&ran.result)
                .u16(ran.error.min(u16::MAX as u32) as u16)
                .done(),
        );
    }
    let host = Arc::clone(host);
    let file = f.id;
    std::thread::spawn(move || {
        let Some(f) = host.by_id(file) else { return };
        let Some(ran) = run(&host, f) else { return };
        for (outbox, b) in mine(&host, &ran, file) {
            outbox.post(&b);
        }
    });
    Some(Push::default().u32(0).text("").u16(0).done())
}

/// `0x47`: a new record id for a table.
fn create_record(f: &Hosted, s: &Session, p: &mut Pop) -> Option<Vec<u8>> {
    p.u32()?;
    p.u32()?;
    let table = p.key()?.into_iter().next()?;
    let mut st = f.lock_store().ok()?;
    if !may(&st, s.login(f.id), &table, &[CREATE], &[].into()) {
        eprintln!("  new record in {} refused: privileges", show(&[table]));
        return Some(code(err::NO_PRIVILEGE));
    }
    let id = st.new_record_id(&table);
    eprintln!("  new record {id} in {}", show(&[table]));
    Some(
        Push::default()
            .u32(0)
            .key(&[fmp12::save::path_elem(id)])
            .done(),
    )
}

/// `0x48`: the next value of a serial-number field.
fn next_serial(f: &Hosted, s: &Session, p: &mut Pop) -> Option<Vec<u8>> {
    p.u32()?;
    p.u32()?;
    p.u32()?;
    let field = fmp12::path_int(p.key()?.first()?)?;
    let table = p.key()?.into_iter().next()?;
    let Some(mut st) = f.lock_for_write() else {
        return Some(code(err::FILE_LOCKED));
    };
    if !may(&st, s.login(f.id), &table, &[CREATE, EDIT], &[].into()) {
        eprintln!("  serial of field {field} refused: privileges");
        return Some(code(err::NO_PRIVILEGE));
    }
    match st.next_serial(&table, field) {
        Ok(v) => {
            eprintln!("  serial of field {field}: {v:?}");
            Some(Push::default().u32(0).text(&v).done())
        }
        Err(e) => {
            eprintln!("  serial of field {field}: {e}");
            Some(code(err::UNAVAILABLE))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::tests::{SALT, hex};

    #[path = "../../../tests/common/mod.rs"]
    mod common;

    /// With a limited account in the file, the client's cached records are
    /// never confirmed: they may lack what was hidden from the account that
    /// read them. FileMaker Pro 26 lists them by count or by id alone.
    #[test]
    fn compare_mod_counts_confirms_no_record_when_an_account_is_limited() {
        let (dir, fx) = common::build("stale-limited");
        let st = store::Store::open(&dir.join("Test.fmp12")).unwrap_or_else(|e| panic!("{e}"));
        let node = vec![fmp12::save::path_elem(fx.table), vec![5]];
        let rec = st
            .entries
            .iter()
            .find(|e| e.path.len() == 3 && e.path[..2] == node[..]);
        let rec = rec.unwrap_or_else(|| panic!("no record")).path[2].clone();
        let ask = |item: Vec<u8>| {
            let b = st.stale(&[fmp12::write::Entry {
                path: node.clone(),
                item,
            }]);
            store::parse_stream(&[], &b)
                .unwrap_or_default()
                .iter()
                .filter(|e| e.path == node)
                .filter_map(|e| store::key_value(&e.item))
                .collect::<Vec<_>>()
        };
        let changed = vec![(rec.clone(), fmp12::save::len_int(1))];
        let count = st.len_int(&[&node[..], std::slice::from_ref(&rec)].concat(), 252);
        assert_eq!(
            ask(fmp12::save::kv_raw(&rec, &fmp12::save::len_int(count))),
            changed
        );
        assert_eq!(ask([&[0][..], &rec].concat()), changed);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn frame(op: u8, file: u32, stack: &[u8]) -> Vec<u8> {
        let mut b = vec![op, 0, 0, 0, 0, 0, 0, 1];
        b.extend(1u32.to_be_bytes());
        b.extend(file.to_be_bytes());
        b.extend(0u32.to_be_bytes());
        b.extend(stack);
        b
    }

    fn protect(text: &str, key: &[u8]) -> Vec<u8> {
        let t = fmp12::save::encode_text(text);
        let ks = auth::keystream(key, &SALT, t.len());
        let mut b: Vec<u8> = t.iter().zip(ks).map(|(a, k)| a ^ k).collect();
        b.extend((t.len() as u32).to_be_bytes());
        b
    }

    struct T {
        host: Arc<Host>,
        fx: common::Fixture,
        dir: std::path::PathBuf,
    }

    fn setup(tag: &str) -> T {
        let (dir, fx) = common::build(tag);
        let host = Host::open_dir(&dir, || 0x8786_5d2f).unwrap_or_else(|e| panic!("{e}"));
        let host = Arc::new(host);
        T { host, fx, dir }
    }

    impl T {
        fn run(&self, s: &mut Session, op: u8, stack: &[u8]) -> Vec<u8> {
            perform(
                &self.host,
                s,
                "test-host",
                "t",
                &frame(op, self.host.files[0].id, stack),
            )
        }

        fn open(&self, s: &mut Session) {
            let mut st = Push::default();
            st.raw(&[0; 12]).text("Test.fmp12").text("host").u16(8);
            let r = self.run(s, 0x4E, &st.done());
            assert_eq!(r[r.len() - 2..], [0, 0]);
        }

        fn login(&self, s: &mut Session, account: &str, pw: &str) -> Vec<u8> {
            self.login_as(s, "tester", account, pw)
        }

        fn login_as(&self, s: &mut Session, user: &str, account: &str, pw: &str) -> Vec<u8> {
            let f = &self.host.files[0];
            let fv = f.lock_store().map_or(0, |st| st.file_value);
            let key = auth::login_key(f.open_value, fv, &SALT);
            let mut st = Push::default();
            st.raw(&protect("", &key))
                .raw(&protect(pw, &key))
                .raw(&protect(account, &key));
            for t in ["10.0", "printer", "English", "fmnet:/host/Test.fmp12", user] {
                st.text(t);
            }
            st.u8(0).u32(1);
            self.run(s, 0x50, &st.done())
        }

        fn table(&self) -> Vec<u8> {
            fmp12::save::path_elem(self.fx.table)
        }

        /// A session logged in as `account`.
        fn session(&self, account: &str) -> Session {
            let mut s = Session::new(SALT);
            self.open(&mut s);
            assert_eq!(self.login(&mut s, account, "test123")[..3], [0, 9, 1]);
            s
        }

        /// commands.md `0x0E`: the record's entries under `[T].[5]`.
        fn upload_record(&self, s: &mut Session, rec: u8, values: &[(u32, &str)]) {
            let mut b = vec![0x20, rec, 0x80];
            for (f, v) in values {
                b.extend(fmp12::write::encode(&Item::Kv {
                    key: *f,
                    data: fmp12::save::encode_text(v),
                }));
            }
            b.extend([0x02, 0xfc, 0x01, 0x01, 0x40, 0x40]);
            let mut st = Push::default();
            st.data(&b)
                .raw(&[0; 16])
                .u16(0xffff)
                .u32(0x82)
                .key(&[self.table(), vec![5]]);
            assert_eq!(self.run(s, 0x0E, &st.done()), DONE);
        }

        /// `0x46` with `list` under `[T].[5]`.
        fn commit(&self, s: &mut Session, list: &[u8]) -> Vec<u8> {
            let tp = self.table();
            let mut b = vec![0x80, 0x28, tp[0], tp[1], 0x80, 0x20, 0x05, 0x80];
            b.extend(list);
            b.extend([0x40, 0x40, 0x40]);
            let mut st = Push::default();
            st.data(&b).raw(&[0; 16]).u16(0xffff).u16(1).u32(3);
            self.run(s, 0x46, &st.done())
        }

        fn on_disk(&self) -> Vec<u8> {
            std::fs::read(self.dir.join("Test.fmp12")).unwrap_or_else(|e| panic!("{e}"))
        }

        fn download(&self, s: &mut Session, key: &[Vec<u8>]) -> Vec<u8> {
            let mut st = Push::default();
            st.raw(&DONE[..22]).u8(0).key(key);
            self.run(s, 0x5A, &st.done())
        }
    }

    impl Drop for T {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// NET-15: over the tunnel the LOGIN user name carries the client's
    /// address after SCSU `1b 68 80` (protocol captures).
    #[test]
    fn tunnel_login_user_name() {
        let wire: Vec<u8> = [b"Admin".as_slice(), &[0x1b, 0x68, 0x80], b"192.0.2.7"]
            .concat()
            .iter()
            .map(|b| b ^ 0x5a)
            .collect();
        let (user, ip) = tunnel_user(&fmp12::text(&wire));
        assert_eq!(user, "Admin");
        assert_eq!(ip, "192.0.2.7".parse().ok());
        assert_eq!(tunnel_user("Admin"), ("Admin".into(), None));
    }

    /// NET-15: the address after U+E000 replaces the session's peer only
    /// over the HTTPS tunnel; on port 5003 it is dropped from the name.
    #[test]
    fn claimed_address_only_over_the_tunnel() {
        let t = setup("tunnel-peer");
        let claim = "tester\u{E000}192.0.2.7";
        let (a, b) = loopback();
        let mut s = Session::new(SALT);
        s.peer = "198.51.100.4:50000".into();
        s.outbox
            .attach(crate::tls::Link::Plain(Arc::new(a)), 0, true);
        t.open(&mut s);
        assert_eq!(
            t.login_as(&mut s, claim, "Admin", "test123")[..3],
            [0, 9, 1]
        );
        assert_eq!(
            (s.user.as_str(), s.peer.as_str()),
            ("tester", "198.51.100.4:50000")
        );

        let mut s = Session::new(SALT);
        s.peer = "127.0.0.1:443".into();
        let ws = crate::tunnel::Ws::new(crate::tls::Link::Plain(Arc::new(b)), Vec::new());
        s.outbox.attach(crate::tls::Link::Ws(Arc::new(ws)), 0, true);
        t.open(&mut s);
        assert_eq!(
            t.login_as(&mut s, claim, "Admin", "test123")[..3],
            [0, 9, 1]
        );
        assert_eq!(
            (s.user.as_str(), s.peer.as_str()),
            ("tester", "192.0.2.7:0")
        );
        let _ = std::fs::remove_dir_all(&t.dir);
    }

    /// Two ends of a loopback TCP connection.
    fn loopback() -> (std::net::TcpStream, std::net::TcpStream) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
        let a = l
            .local_addr()
            .and_then(std::net::TcpStream::connect)
            .unwrap_or_else(|e| panic!("{e}"));
        let (b, _) = l.accept().unwrap_or_else(|e| panic!("{e}"));
        (a, b)
    }
    #[test]
    fn file_list() {
        let t = setup("list");
        let mut s = Session::new(SALT);
        // No credentials (first automatic attempt): error 18.
        let r = t.run(&mut s, 0x4D, &hex("00000000000000000000000000000000 0000 0000 ffff 0000000000 3c373b2a2a 00000005 0000 0008"));
        assert_eq!(r[..2], [0x80, 0x40]);
        assert_eq!(r[r.len() - 2..], [0, 18]);
        // Typed account: the payload of a live session (Admin / test123).
        let live = hex(
            "00000000000000000000000000000000 00000000 ffff 000000 849c1016d2 00000005
             96940212933444 00000007 a3951c0fcc 00000005 3c373b2a2a 00000005 0000 0008",
        );
        let r = t.run(&mut s, 0x4D, &live);
        assert_eq!(r[r.len() - 2..], [0, 0]);
        let name = fmp12::save::encode_text("Test.fmp12");
        assert!(r.windows(name.len()).any(|w| w == name));
        let list = |account: &str, pw: &str| {
            let mut st = Push::default();
            st.raw(&DONE[..22]).raw(&[0; 3]);
            st.raw(&protect("fmapp", &auth::HOST_KEY))
                .raw(&protect(pw, &auth::HOST_KEY))
                .raw(&protect(account, &auth::HOST_KEY))
                .text("fmapp")
                .u16(0)
                .u16(8);
            let r = t.run(&mut Session::new(SALT), 0x4D, &st.done());
            u16::from_be_bytes([r[r.len() - 2], r[r.len() - 1]])
        };
        assert_eq!(list("user", "test123"), 0);
        assert_eq!(list("Admin", "wrong1"), 212);
        assert_eq!(list("nofmapp", "test123"), 9);
        assert_eq!(list("nobody", "x"), 9);
    }

    #[test]
    fn fmapp_for_all_users() {
        let t = setup("fmapp-all");
        let Ok(mut st) = t.host.files[0].lock_store() else {
            panic!("store lock")
        };
        let sess = st
            .security
            .login("nofmapp", "test123")
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert!(!has_fmapp(&st, &sess));
        let Some(id) = st
            .security
            .extended
            .iter()
            .find(|e| e.keyword == "fmapp")
            .map(|e| e.id)
        else {
            panic!("no fmapp")
        };
        let at = |v: [u8; 2]| {
            let k = vec![
                vec![23],
                vec![3],
                vec![5],
                fmp12::save::path_elem(id),
                fmp12::save::path_elem(2),
            ];
            (k, Upload::Put(v.to_vec()))
        };
        // Key 02 = 01 00: every account has network access.
        let (k, u) = at([1, 0]);
        st.upload(&k, u).unwrap_or_else(|e| panic!("{e}"));
        assert!(has_fmapp(&st, &sess));
        // 01 01: only the listed sets.
        let (k, u) = at([1, 1]);
        st.upload(&k, u).unwrap_or_else(|e| panic!("{e}"));
        assert!(!has_fmapp(&st, &sess));
    }

    /// SEC-01: refusals of LOGIN `0x50`, and [Guest].
    #[test]
    fn login_refusals_and_guest() {
        let t = setup("sec01-login");
        let try_login = |account: &str, pw: &str| {
            let mut s = Session::new(SALT);
            t.open(&mut s);
            t.login(&mut s, account, pw)
        };
        // Inactive account: 210; must change its password: 211.
        assert_eq!(try_login("off", "test123"), hex("0009 00 00d2"));
        assert_eq!(try_login("off", "wrong1"), hex("0009 00 00d2"));
        assert_eq!(try_login("chg", "test123"), hex("0009 01 00 02 00d3"));
        assert_eq!(try_login("chg", "wrong1"), hex("0009 00 00d4"));
        // [Guest] by its name (what "Sign in as Guest" sends): off by default.
        assert_eq!(try_login(GUEST, ""), hex("0009 00 00d2"));
        // The name "[Guest]" is no account name.
        assert_eq!(try_login("[Guest]", ""), hex("0009 00 00d4"));
        let guest_set = {
            let Ok(mut st) = t.host.files[0].lock_store() else {
                panic!("lock")
            };
            let g = st.security.accounts.iter_mut().find(|a| a.is_guest());
            let Some(g) = g else { panic!("no guest") };
            g.active = true;
            g.privilege_set
        };
        // On, without `fmapp`: 9.
        assert_eq!(try_login(GUEST, ""), hex("0009 00 0009"));
        if let Ok(mut st) = t.host.files[0].lock_store() {
            for x in st.security.extended.iter_mut() {
                if x.keyword == "fmapp" {
                    x.sets.insert(guest_set);
                }
            }
        }
        assert_eq!(try_login(GUEST, "")[..3], [0, 9, 1]);
        // The file list takes [Guest] too.
        let mut st = Push::default();
        st.raw(&DONE[..22]).raw(&[0; 3]);
        st.raw(&protect("fmapp", &auth::HOST_KEY))
            .raw(&protect("", &auth::HOST_KEY))
            .raw(&protect(GUEST, &auth::HOST_KEY))
            .text("fmapp")
            .u16(0)
            .u16(8);
        let list = st.done();
        let r = t.run(&mut Session::new(SALT), 0x4D, &list);
        assert_eq!(r[r.len() - 2..], [0, 0]);
        // `denyGuestAndAutoLogin`: the same active guest is refused as
        // inactive, at LOGIN and in the file list.
        t.host.deny_guest.store(true, Ordering::Relaxed);
        assert_eq!(try_login(GUEST, ""), hex("0009 00 00d2"));
        let r = t.run(&mut Session::new(SALT), 0x4D, &list);
        assert_ne!(r[r.len() - 2..], [0, 0]);
    }

    /// SEC-01: "Filter databases" off lists every file without credentials.
    #[test]
    fn list_all_files() {
        let mut t = setup("sec01-list");
        let none = hex(
            "00000000000000000000000000000000 0000 0000 ffff 0000000000 3c373b2a2a 00000005 0000 0008",
        );
        let r = t.run(&mut Session::new(SALT), 0x4D, &none);
        assert_eq!(r[r.len() - 2..], [0, 18]);
        let Some(h) = Arc::get_mut(&mut t.host) else {
            panic!("shared host")
        };
        h.list_all_files = true;
        let r = t.run(&mut Session::new(SALT), 0x4D, &none);
        assert_eq!(r[r.len() - 2..], [0, 0]);
        let name = fmp12::save::encode_text("Test.fmp12");
        assert!(r.windows(name.len()).any(|w| w == name));
    }

    /// SEC-01: `--max-clients` counts logged-in sessions; LOGIN gets 812
    /// beyond (FileMaker Pro 26: "the host's capacity has been exceeded").
    #[test]
    fn max_clients() {
        let mut t = setup("sec01-max");
        let Some(h) = Arc::get_mut(&mut t.host) else {
            panic!("shared host")
        };
        h.max_clients = 1.into();
        let mut a = Session::new(SALT);
        t.open(&mut a);
        assert_eq!(t.login(&mut a, "Admin", "test123")[..3], [0, 9, 1]);
        let mut b = Session::new(SALT);
        t.open(&mut b);
        assert_eq!(t.login(&mut b, "user", "test123"), hex("0009 00 032c"));
        // The client already in logs in again; once it leaves, b gets in.
        t.open(&mut a);
        assert_eq!(t.login(&mut a, "user", "test123")[..3], [0, 9, 1]);
        a.close(&t.host);
        assert_eq!(t.login(&mut b, "user", "test123")[..3], [0, 9, 1]);
    }

    /// SEC-01: which sessions the session timeout applies to.
    #[test]
    fn idle_disconnect_by_privilege_set() {
        let t = setup("sec01-idle");
        for (account, out) in [("Admin", false), ("idle", true)] {
            let mut s = Session::new(SALT);
            assert!(!s.idle_disconnect());
            t.open(&mut s);
            assert_eq!(t.login(&mut s, account, "test123")[..3], [0, 9, 1]);
            assert_eq!(s.idle_disconnect(), out, "{account}");
        }
    }

    #[test]
    fn open_login_download() {
        let t = setup("login");
        let mut s = Session::new(SALT);
        t.open(&mut s);
        // Before a login, only the file information is served.
        let r = t.download(&mut s, &[vec![2]]);
        assert_eq!((r[0], &r[r.len() - 3..]), (0x80, &[2, 0, 0][..]));
        // And its values: `[2].[254]` (the LOGIN value), read again when
        // a client resumes after a lost connection.
        let r = t.download(&mut s, &[vec![2], vec![254]]);
        assert_eq!(r[r.len() - 3..], [1, 0, 0]);
        assert_eq!(r[r.len() - 5..r.len() - 3], [0, 4]);
        // Nothing else: the accounts (verifiers) and privilege sets stay
        // behind the login.
        for k in [
            vec![vec![23], vec![1]],
            vec![vec![23], vec![1], vec![5]],
            vec![vec![23]],
        ] {
            assert_eq!(t.download(&mut s, &k), [&DONE[..22], &[0; 6]].concat());
        }
        let rec = vec![t.table(), vec![5], vec![1]];
        assert_eq!(t.download(&mut s, &rec), [&DONE[..22], &[0; 6]].concat());
        assert_eq!(t.run(&mut s, 0x5C, &[0]), code(err::NO_PRIVILEGE));
        // authentication.md §6 replies.
        assert_eq!(t.login(&mut s, "Admin", "wrong1"), hex("0009 00 00d4"));
        assert_eq!(
            t.login(&mut s, "Admin", "test123"),
            hex("0009 01 02 02 0000")
        );
        let r = t.download(&mut s, &rec);
        assert_eq!(r[0], 0x80);
        let ada = fmp12::save::encode_text("Ada");
        assert!(r.windows(3).any(|w| w == ada));
        assert_eq!(r[r.len() - 3..], [2, 0, 0]);
        // A value of a node: `[T]` key 0, the last record id (len-int 3).
        let r = t.download(&mut s, &[t.table(), vec![0]]);
        assert_eq!(r, [&DONE[..], &[1, 3, 0, 2, 1, 0, 0]].concat());
        // A data-entry account logs in too; no `fmapp`, no login.
        let mut u = Session::new(SALT);
        t.open(&mut u);
        assert_eq!(t.login(&mut u, "user", "test123")[..3], [0, 9, 1]);
        let mut n = Session::new(SALT);
        t.open(&mut n);
        assert_eq!(t.login(&mut n, "nofmapp", "test123"), hex("0009 00 0009"));
    }

    #[test]
    fn locks_conflict_across_sessions() {
        let t = setup("locks");
        let mut a = Session::new(SALT);
        let mut b = Session::new(SALT);
        for s in [&mut a, &mut b] {
            t.open(s);
            t.login(s, "Admin", "test123");
        }
        let lock = |s: &mut Session, rec: u8| {
            // commands.md `0x3C`, as sent for a record.
            let mut st = Push::default();
            st.u64(0xab36_2fe6).u32(u32::MAX).u8(1);
            st.key(&[t.table(), vec![5], vec![rec]]);
            let id = t.host.files[0].id;
            st.u32(id).u32(id).u32(3).u16(9);
            t.run(s, 0x3C, &st.done())
        };
        assert_eq!(lock(&mut a, 2), hex("0100 02 0000"));
        // commands.md `0x3C`: u8 0, the holder's "user (account)", 8003.
        let mut busy = Push::default();
        busy.u8(0).text("tester (Admin)").u16(err::LOCK_CONFLICT);
        assert_eq!(lock(&mut b, 2), busy.done());
        assert_eq!(
            busy.u8(0).text(" (Admin)").u16(8003).done(),
            hex("00 7a721b3e37333473 00000008 1f43")
        );
        assert_eq!(lock(&mut b, 3), hex("0100 02 0000"));
        // No such item yet.
        assert_eq!(lock(&mut b, 9), [0, 0, 0]);
        // UNLOCK returns the request header; then b gets the lock.
        let mut st = Push::default();
        st.u64(0).key(&[t.table(), vec![5], vec![2]]);
        st.u32(t.host.files[0].id).u32(4).u16(9);
        let req = st.done();
        let r = t.run(&mut a, 0x3E, &req);
        assert_eq!(r, frame(0x3E, t.host.files[0].id, &[]));
        assert_eq!(lock(&mut b, 2), hex("0100 02 0000"));
        // A closed connection drops its locks.
        b.close(&t.host);
        assert_eq!(lock(&mut a, 3), hex("0100 02 0000"));
    }

    #[test]
    fn intent_locks_on_ancestors() {
        let t = setup("intent");
        let mut a = Session::new(SALT);
        let mut b = Session::new(SALT);
        for s in [&mut a, &mut b] {
            t.open(s);
            t.login(s, "Admin", "test123");
        }
        let id = t.host.files[0].id;
        let lock = |s: &mut Session, key: &[Vec<u8>], ty: u16| {
            let mut st = Push::default();
            st.u64(0).u32(u32::MAX).u8(1).key(key);
            st.u32(id).u32(id).u32(3).u16(ty);
            let r = t.run(s, 0x3C, &st.done());
            r.ends_with(&err::LOCK_CONFLICT.to_be_bytes())
        };
        let table = t.table();
        let records = [table.clone(), vec![5]];
        let rec = |n: u8| [table.clone(), vec![5], vec![n]];
        // Record locks under one table do not block each other.
        assert!(!lock(&mut a, &rec(1), 9));
        assert!(!lock(&mut b, &rec(2), 9));
        // A lock on the records node waits for the record locks below it.
        assert!(lock(&mut b, &records, 9));
        assert!(lock(&mut a, std::slice::from_ref(&table), 10));
        // Reads below: intent read on the node, still blocked by a write.
        assert!(!lock(&mut a, &rec(3), 6));
        // b lets go of everything; a holds record 1 and reads record 3.
        b.close(&t.host);
        let mut b = Session::new(SALT);
        t.open(&mut b);
        t.login(&mut b, "Admin", "test123");
        // A read of the node is compatible with a's intent read from
        // record 3 but not with the intent write from record 1.
        assert!(lock(&mut b, &records, 6));
        // a takes the whole table: then b's record locks below it fail.
        let mut c = Session::new(SALT);
        t.open(&mut c);
        t.login(&mut c, "Admin", "test123");
        a.close(&t.host);
        assert!(!lock(&mut c, &records, 10));
        assert!(lock(&mut b, &rec(4), 9));
        assert!(lock(&mut b, &rec(4), 6));
        // Other tables and the schema lock are not on the path.
        assert!(!lock(&mut b, &[vec![8]], 9));
        assert!(!lock(&mut b, &[vec![0x80, 9], vec![5], vec![1]], 9));
    }

    #[test]
    fn commit_lists_large_record_ids() {
        let t = vec![0x80, 1];
        let item = |id: u32, v: u8| {
            let key = fmp12::save::path_elem(id);
            let ev = fmstore::stream::Event::Value {
                key,
                value: vec![v],
                flags: 0,
            };
            fmstore::stream::encode(&[ev]).unwrap_or_default()
        };
        let list: Vec<Entry> = [(5, 1), (300, 3), (40_001, 1)]
            .into_iter()
            .map(|(id, v)| Entry {
                path: vec![t.clone(), vec![5]],
                item: item(id, v),
            })
            .collect();
        let mut list = list;
        // An edited container field: listed under `[T].[5].[R].[F]`, twice.
        for _ in 0..2 {
            list.push(Entry {
                path: vec![t.clone(), vec![5], vec![7], vec![2]],
                item: fmp12::save::kv_raw(&[1], b"x"),
            });
        }
        let got: Vec<(u32, bool)> = listed(&list)
            .unwrap_or_default()
            .into_iter()
            .map(|(c, _)| (c.record, c.delete))
            .collect();
        assert_eq!(got, [(5, false), (300, true), (40_001, false), (7, false)]);
    }

    #[test]
    fn edit_create_delete_commit() {
        let t = setup("commit");
        let mut s = Session::new(SALT);
        t.open(&mut s);
        t.login(&mut s, "Admin", "test123");
        let fx = &t.fx;
        let tp = t.table();
        let upload =
            |s: &mut Session, rec: u8, values: &[(u32, &str)]| t.upload_record(s, rec, values);
        let commit = |s: &mut Session, list: &[u8]| t.commit(s, list);
        // Edit record 2's City, as in the live session.
        upload(
            &mut s,
            2,
            &[(fx.id, "2"), (fx.name, "Grace"), (fx.city, "Cambridge")],
        );
        let set = store::id_set_entries(&[], &[fx.city].into())
            .into_iter()
            .flat_map(|e| e.item)
            .collect::<Vec<u8>>();
        let mut list = vec![0x20, 0x02, 0x80];
        list.extend(set);
        list.push(0x40);
        assert_eq!(commit(&mut s, &list), DONE);
        // New record: id, serial, upload, commit (`[T].[5]` key R = 1).
        let mut st = Push::default();
        st.key(std::slice::from_ref(&tp)).u32(1).u32(4);
        let r = t.run(&mut s, 0x47, &st.done());
        assert_eq!(r, hex("00000000 01 04 02"));
        let mut st = Push::default();
        st.key(std::slice::from_ref(&tp))
            .key(&[fmp12::save::path_elem(fx.id)])
            .u32(0)
            .u32(1)
            .u32(2);
        let r = t.run(&mut s, 0x48, &st.done());
        assert_eq!(r, Push::default().u32(0).text("4").done());
        upload(
            &mut s,
            4,
            &[(fx.id, "4"), (fx.name, "Barbara"), (fx.city, "Boston")],
        );
        assert_eq!(commit(&mut s, &[0x01, 0x04, 0x01]), DONE);
        // Delete record 1.
        assert_eq!(commit(&mut s, &[0x01, 0x01, 0x03]), DONE);
        // A commit naming a record never uploaded is refused.
        assert_eq!(commit(&mut s, &[0x01, 0x07, 0x01]), code(err::FILE_LOCKED));

        // What is on disk, read back with BaseCraft.
        let f = fmp12::File::open(t.dir.join("Test.fmp12")).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(f.unreached_leaves(), 0);
        let tables = fmp12::schema::tables(&f).unwrap_or_default();
        let table = tables
            .iter()
            .find(|x| x.id == fx.table)
            .unwrap_or_else(|| panic!());
        let recs = fmp12::schema::records(&f, table).unwrap_or_default();
        assert_eq!(recs.keys().copied().collect::<Vec<_>>(), [2, 3, 4]);
        assert_eq!(recs[&2][&fx.city], "Cambridge");
        assert_eq!(recs[&4][&fx.name], "Barbara");
        assert_eq!(table.fields[&fx.id].serial_next, "5");
        assert_eq!(fmp12::save::last_record_id(&f, fx.table).ok(), Some(4));
        // The rebuilt index answers finds (find.md): a word range on
        // City, and a join on City's values as a portal sends it.
        let boston = fmstore::index::index_key(
            "Boston",
            fmstore::index::Lang::English,
            fmstore::index::Sub::Words,
        )
        .unwrap_or_default()
        .remove(0)
        .key;
        let city = fmp12::save::path_elem(fx.city);
        type Step = (u32, Vec<(u32, Vec<u8>)>);
        let q = |s: &mut Session, steps: &[Step], input: &[Entry]| {
            let mut es = vec![Entry {
                path: vec![],
                item: vec![0x80],
            }];
            let mark = |p: Vec<Vec<u8>>| Entry {
                path: p,
                item: vec![0x80],
            };
            es.push(mark(vec![vec![1]]));
            for (n, kvs) in steps {
                let p = vec![vec![1], fmp12::save::path_elem(*n)];
                es.push(mark(p.clone()));
                for (k, v) in kvs {
                    es.push(Entry {
                        path: p.clone(),
                        item: fmp12::write::encode(&Item::Kv {
                            key: *k,
                            data: v.clone(),
                        }),
                    });
                }
            }
            es.extend(input.iter().cloned());
            let b = store::stream(es.iter(), 0);
            let mut st = Push::default();
            st.data(&b).raw(&[0; 16]).u16(0xffff).u8(0);
            let r = t.run(s, 0x56, &st.done());
            let n =
                u32::from_be_bytes(r[r.len() - 23..r.len() - 19].try_into().unwrap_or_default());
            store::parse_stream(&[vec![3]], &r[..n as usize])
                .unwrap_or_default()
                .iter()
                .filter_map(|e| fmp12::chunk::parse(&e.item).ok())
                .flatten()
                // A 1-byte single id, or a bitmap under key 0.
                .flat_map(|c| match c {
                    fmp12::Chunk::Data([id]) => vec![*id as u32],
                    fmp12::Chunk::Kv { key: 0, data } => {
                        fmstore::index::bitmap_ids(0, data).unwrap_or_default()
                    }
                    _ => Vec::new(),
                })
                .collect::<Vec<u32>>()
        };
        let path = |p: &[u8]| p.iter().flat_map(|c| [1, *c]).collect::<Vec<u8>>();
        let table_kv = (5, [&[tp.len() as u8][..], &tp].concat());
        let step = |op: u8, more: Vec<(u32, Vec<u8>)>| {
            let mut kvs = vec![
                (0, vec![op]),
                (1, path(&[2, 1])),
                (2, path(&[3, 2])),
                table_kv.clone(),
            ];
            kvs.extend(more);
            kvs
        };
        let key = |k: &[u8]| [&[k.len() as u8 + 1, k.len() as u8][..], k].concat();
        let mut finder = vec![2, 0, 1];
        finder.extend(key(&tp));
        finder.extend(key(&city));
        finder.extend([0, 1]);
        finder.extend(key(&boston));
        finder.extend(key(&[&boston[..], &[0xff, 0xfe]].concat()));
        let input = |p: Vec<Vec<u8>>, item: Item| {
            vec![
                Entry {
                    path: vec![vec![2]],
                    item: vec![0x80],
                },
                Entry {
                    path: p.clone(),
                    item: vec![0x80],
                },
                Entry {
                    path: p,
                    item: fmp12::write::encode(&item),
                },
            ]
        };
        let req = vec![vec![2], vec![1]];
        assert_eq!(
            q(
                &mut s,
                &[(1, step(0x0A, vec![]))],
                &input(
                    req.clone(),
                    Item::Kv {
                        key: 1,
                        data: finder
                    }
                )
            ),
            [4]
        );
        // A portal: City = the value index key of "Cambridge".
        let cam = fmstore::index::index_key(
            "Cambridge",
            fmstore::index::Lang::English,
            fmstore::index::Sub::Whole,
        )
        .unwrap_or_default()
        .remove(0)
        .key;
        let mut pred = vec![0];
        pred.extend(key(&city));
        pred.extend(key(&city));
        let mut es = input(
            vec![vec![2], vec![1], vec![1], city.clone()],
            Item::Data(cam),
        );
        es.extend(
            input(vec![vec![2], vec![3]], Item::Kv { key: 1, data: pred })
                .into_iter()
                .skip(1),
        );
        assert_eq!(
            q(&mut s, &[(1, step(0x0C, vec![(3, path(&[2, 3]))]))], &es),
            [2]
        );
    }

    /// Steps of a query program that write (schema.md §5) need full access,
    /// as `UPLOAD_TO_HOST` does.
    #[test]
    fn writing_query_steps_need_full_access() {
        let t = setup("sec-query");
        let comp = |p: &[u8]| p.iter().flat_map(|c| [1, *c]).collect::<Vec<u8>>();
        let kv = |k: u32, v: Vec<u8>| fmp12::write::encode(&Item::Kv { key: k, data: v });
        let run = |s: &mut Session, step: Vec<u8>, input: &[u8]| {
            let mut b = vec![0x80, 0x20, 1, 0x80, 0x20, 1, 0x80];
            b.extend(step);
            b.extend([0x40, 0x40]);
            b.extend(input);
            b.push(0x40);
            let mut st = Push::default();
            st.data(&b).raw(&[0; 16]).u16(0xffff).u8(0);
            t.run(s, 0x56, &st.done())
        };
        let font = [
            0x20, 2, 0x80, 0x20, 1, 0x80, 0x28, 0x80, 0x05, 0x80, 0x04, 0x03, 0x0e, 0x3b, 0x32,
            0x35, 0x37, 0x3b, 0x40, 0x40, 0x40,
        ];
        let insert = |dest: &[u8]| {
            let step = [kv(0, vec![0x28]), kv(1, comp(&[2, 1])), kv(2, comp(dest))];
            step.concat()
        };
        let alloc = [kv(0, vec![0x2b]), kv(10, vec![1, 4]), kv(13, comp(&[3, 1]))].concat();
        let exists = [kv(0, vec![0x29]), kv(1, comp(&[38])), kv(2, comp(&[3, 1]))].concat();
        let before = t.on_disk();
        let mut u = t.session("user");
        // A font new to the file is the exception (`fonts_of_a_writing_account`).
        for dest in [&[25][..], &[25, 6], &[26, 5]] {
            assert_eq!(run(&mut u, insert(dest), &font), code(err::NO_PRIVILEGE));
        }
        assert_eq!(run(&mut u, alloc, &[]), code(err::NO_PRIVILEGE));
        assert!(before == t.on_disk());
        // Reading steps go on.
        assert_eq!(run(&mut u, exists, &[])[..2], [0x80, 0x20]);
    }

    /// An edited record in a commit list, `field` in its set of fields.
    fn edited(r: u8, field: u32) -> Vec<u8> {
        let set = store::id_set_entries(&[], &[field].into());
        let set = set.into_iter().flat_map(|e| e.item);
        [0x20, r, 0x80]
            .into_iter()
            .chain(set)
            .chain([0x40])
            .collect()
    }

    /// Record commands follow the privilege set's table and field rights.
    #[test]
    fn record_commands_follow_the_privilege_set() {
        let t = setup("sec-records");
        let fx = &t.fx;
        let refused = code(err::NO_PRIVILEGE);
        let edit = |r| edited(r, fx.city);
        let ada = |city| [(fx.id, "1"), (fx.name, "Ada"), (fx.city, city)];
        let before = t.on_disk();
        let mut v = t.session("view");
        let mut st = Push::default();
        st.key(&[t.table()]).u32(1).u32(4);
        let create = st.done();
        assert_eq!(t.run(&mut v, 0x47, &create), refused);
        t.upload_record(&mut v, 4, &[(fx.name, "New")]);
        assert_eq!(t.commit(&mut v, &[0x01, 0x04, 0x01]), refused);
        t.upload_record(&mut v, 1, &ada("Paris"));
        assert_eq!(t.commit(&mut v, &edit(1)), refused);
        assert_eq!(t.commit(&mut v, &[0x01, 0x01, 0x03]), refused);
        let mut st = Push::default();
        st.key(&[t.table(), vec![31], vec![5], vec![1]])
            .u32(u32::MAX);
        assert_eq!(t.run(&mut v, 0x57, &st.done()), refused);
        let mut st = Push::default();
        st.data(&[0x80, 0x40])
            .raw(&[0; 16])
            .u16(0xffff)
            .u8(0)
            .key(&[t.table()])
            .key(&[fmp12::save::path_elem(fx.name)])
            .text("")
            .raw(&[0; 16]);
        assert_eq!(t.run(&mut v, 0x58, &st.done()), refused);
        assert!(before == t.on_disk());

        // A view-only field: refused when its value changes, and only then.
        let mut n = t.session("nocity");
        t.upload_record(&mut n, 1, &ada("Paris"));
        assert_eq!(t.commit(&mut n, &edit(1)), refused);
        assert!(before == t.on_disk());
        let same = [(fx.id, "1"), (fx.name, "Ada L."), (fx.city, "London")];
        t.upload_record(&mut n, 1, &same);
        assert_eq!(t.commit(&mut n, &edit(1)), DONE);

        // Data entry: records yes, other nodes of the file no.
        let mut u = t.session("user");
        t.upload_record(&mut u, 1, &ada("Paris"));
        assert_eq!(t.commit(&mut u, &edit(1)), DONE);
        assert_eq!(t.commit(&mut u, &[0x01, 0x03, 0x03]), DONE);
        let before = t.on_disk();
        let list = [
            0x80, 0x20, 0x19, 0x80, 0x20, 5, 0x80, 1, 1, 3, 0x40, 0x40, 0x40,
        ];
        let mut st = Push::default();
        st.data(&list).raw(&[0; 16]).u16(0xffff).u16(1).u32(3);
        assert_eq!(t.run(&mut u, 0x46, &st.done()), refused);
        assert!(before == t.on_disk());
    }

    /// A field that enters its own value on creation only: free in a new
    /// record, held to the field's rights in one the file has.
    #[test]
    fn creation_values_are_protected_on_edits() {
        let t = setup("sec-serial");
        let (fx, before) = (&t.fx, t.on_disk());
        if let Ok(mut st) = t.host.files[0].lock_store() {
            for s in st.security.sets.iter_mut().filter(|s| s.name == "No city") {
                for a in s.tables.values_mut() {
                    a.fields.insert(fx.id, fmp12::security::VIEW_ONLY);
                }
            }
        }
        let mut n = t.session("nocity");
        let row = |id| [(fx.id, id), (fx.name, "Ada"), (fx.city, "London")];
        t.upload_record(&mut n, 1, &row("9"));
        assert_eq!(t.commit(&mut n, &edited(1, fx.id)), code(err::NO_PRIVILEGE));
        assert!(before == t.on_disk());
        t.upload_record(&mut n, 4, &[(fx.id, "4"), (fx.name, "New")]);
        assert_eq!(t.commit(&mut n, &[0x01, 0x04, 0x01]), DONE);
    }

    /// The rights of a long commit list are judged without reading the
    /// file again for each record.
    #[test]
    fn long_commit_lists_are_judged_at_once() {
        const N: u32 = 1_000;
        let t = with_scripts("sec-long");
        let key = vec![vec![17], vec![5], vec![1], vec![0xf1]];
        let mut scan = std::time::Duration::MAX;
        if let Ok(mut st) = t.host.files[0].lock_store() {
            st.upload(&key, Upload::Put(1u64.to_be_bytes().to_vec()))
                .unwrap_or_else(|e| panic!("{e}"));
            // "View" has no right to delete, but may run the script.
            for s in st.security.sets.iter_mut().filter(|s| s.name == "View") {
                s.set_item_access(fmp12::security::SCRIPTS, None, fmp12::security::EXECUTABLE);
            }
            for _ in 0..3 {
                let at = Instant::now();
                assert!(fmstore::scripts::read_scripts(st.file.bytes()).is_ok());
                scan = scan.min(at.elapsed());
            }
        }
        let mut v = t.session("view");
        // Deletions of records 3 to N + 2 (a record listed twice counts once).
        let ids = (3..N + 3).map(|id| fmstore::stream::Event::Value {
            key: fmp12::save::path_elem(id),
            value: vec![3],
            flags: 0,
        });
        let list =
            fmstore::stream::encode(&ids.collect::<Vec<_>>()).unwrap_or_else(|e| panic!("{e:?}"));
        let at = Instant::now();
        assert_eq!(t.commit(&mut v, &list), DONE);
        let took = at.elapsed();
        assert!(took < scan * (N / 4), "{took:?}, one scan {scan:?}");
    }

    /// An account that may run a script with full access privileges is not
    /// refused: the client is taken to send the script's changes as the
    /// account's own (to verify).
    #[test]
    fn full_access_scripts_may_commit() {
        for (flags, want) in [(0u64, code(err::NO_PRIVILEGE)), (1, DONE.to_vec())] {
            let t = with_scripts("sec-elevated");
            // Script 1, key F1: "Run with full access privileges".
            let key = vec![vec![17], vec![5], vec![1], vec![0xf1]];
            let put = Upload::Put(flags.to_be_bytes().to_vec());
            if let Ok(mut st) = t.host.files[0].lock_store() {
                st.upload(&key, put).unwrap_or_else(|e| panic!("{e}"));
            }
            let mut n = t.session("nocity");
            t.upload_record(&mut n, 1, &[(t.fx.name, "Ada"), (t.fx.city, "Paris")]);
            assert_eq!(t.commit(&mut n, &edited(1, t.fx.city)), want, "{flags}");
        }
    }

    /// Replays QUERY requests captured between FileMaker Pro and FileMaker
    /// Server and compares the replies octet for octet. Runs when
    /// `BASECRAFT_SERVER_REPLAY` names a folder holding the hosted file
    /// (`Test.fmp12`, a copy) and `queries.txt`: per line a label, the
    /// request stack and the reply, in hex; a label starting with `skip`
    /// is reported, not checked; a label `cmd-XX` is another command of
    /// the session (opcode XX), run but not checked. The file's accounts must include
    /// Admin / test123.
    #[test]
    fn replay_captured_queries() {
        let Ok(src) = std::env::var("BASECRAFT_SERVER_REPLAY") else {
            return;
        };
        let src = std::path::Path::new(&src);
        let dir = std::env::temp_dir().join(format!("bcsrv-replay-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        std::fs::copy(src.join("Test.fmp12"), dir.join("Test.fmp12"))
            .unwrap_or_else(|e| panic!("{e}"));
        let host = Host::open_dir(&dir, || 0x8786_5d2f).unwrap_or_else(|e| panic!("{e}"));
        let fx = common::Fixture {
            table: 0,
            id: 0,
            name: 0,
            city: 0,
        };
        let t = T {
            host: Arc::new(host),
            fx,
            dir,
        };
        let mut s = Session::new(SALT);
        t.open(&mut s);
        assert_eq!(t.login(&mut s, "Admin", "test123")[2], 1);
        let lines = std::fs::read_to_string(src.join("queries.txt")).unwrap_or_default();
        let (mut same, mut bad) = (0, Vec::new());
        for l in lines.lines() {
            let v: Vec<&str> = l.split_whitespace().collect();
            let [label, req, rep] = v[..] else { continue };
            // Other commands of the session, run in order so that the file
            // goes through the states the queries saw; not compared.
            if let Some(op) = label.strip_prefix("cmd-") {
                let op = u8::from_str_radix(op, 16).unwrap_or(0);
                t.run(&mut s, op, &hex(req.trim_start_matches('-')));
                continue;
            }
            let got = t.run(&mut s, 0x56, &hex(req));
            if got == hex(rep) {
                same += 1;
            } else {
                let tag = if label.starts_with("skip") {
                    "skipped"
                } else {
                    "DIFFERS"
                };
                eprintln!(
                    "{tag} {label}
  host {rep}
  ours {}",
                    got.iter().map(|b| format!("{b:02x}")).collect::<String>()
                );
                if tag == "DIFFERS" {
                    bad.push(label.to_string());
                }
            }
        }
        eprintln!("replay: {same} identical, {} differ", bad.len());
        // With `want.fmp12`, FileMaker Server's file after the session: the
        // records must end up the same (values computed by the host, such
        // as stored calculations, included).
        if let Ok(want) = fmp12::File::open(src.join("want.fmp12")) {
            let records = |es: Vec<fmp12::write::Entry>| -> BTreeSet<String> {
                es.into_iter()
                    .filter(|e| e.path.len() >= 3 && e.path[0].len() == 2 && e.path[1] == [5])
                    .map(|e| format!("{} {:02x?}", show(&e.path), e.item))
                    .collect()
            };
            let ours = records(
                t.host.files[0]
                    .lock_store()
                    .map_or_else(|_| Vec::new(), |st| st.entries.clone()),
            );
            let want = records(fmp12::write::entries(&want).unwrap_or_default());
            eprintln!("records: {} values compared", want.len());
            for l in want.difference(&ours) {
                eprintln!("missing {l}");
                bad.push(l.clone());
            }
            for l in ours.difference(&want) {
                eprintln!("extra   {l}");
                bad.push(l.clone());
            }
        }
        assert!(bad.is_empty(), "{bad:?}");
    }

    /// The `0x0D` stack (schema.md §2): stream, error block, empty second
    /// key, value, kind, key.
    fn upload_stack(key: &[Vec<u8>], kind: u8, value: &[u8], stream: &[u8]) -> Vec<u8> {
        let mut st = Push::default();
        st.data(stream).raw(&[0; 16]).u16(0xffff).u8(0);
        st.raw(value).u16(value.len() as u16).u8(kind).key(key);
        st.done()
    }

    #[test]
    fn schema_edit_upload_update_table() {
        let t = setup("schema");
        let mut a = Session::new(SALT);
        let mut b = Session::new(SALT);
        for s in [&mut a, &mut b] {
            t.open(s);
            t.login(s, "Admin", "test123");
        }
        let fx = &t.fx;
        let tp = t.table();
        let catalogue = vec![tp.clone(), vec![3]];
        // `0x0F` DOWNLOAD_FROM_HOST: a node, without the u16 error.
        let mut st = Push::default();
        st.raw(&DONE[..22]).u8(0).key(&catalogue);
        let r = t.run(&mut a, 0x0F, &st.done());
        assert_eq!(
            (r[0], &r[r.len() - 22..]),
            (0x80, &[&[0; 21][..], &[2]].concat()[..])
        );

        // What the client uploads after adding Note and deleting City: the
        // whole catalogue, with City's pending deletion (flags 0x1e1).
        let path = t.dir.join("Test.fmp12");
        let file = fmp12::File::open(&path).unwrap_or_else(|e| panic!("{e}"));
        let mut ed = fmp12::schema_edit::Editor::open(&file).unwrap_or_else(|e| panic!("{e}"));
        let note = ed
            .add_field(
                fx.table,
                &fmp12::schema_edit::FieldSpec::new("Note", fmp12::schema::DataType::Text),
            )
            .unwrap_or_else(|e| panic!("{e}"));
        ed.delete_field(fx.table, fx.city)
            .unwrap_or_else(|e| panic!("{e}"));
        let edited = ed
            .finish()
            .and_then(fmp12::File::from_bytes)
            .unwrap_or_else(|e| panic!("{e}"));
        let mut es: Vec<Entry> = fmp12::write::entries(&edited)
            .unwrap_or_default()
            .into_iter()
            .filter(|e| e.path.starts_with(&catalogue))
            .collect();
        let pending = [&catalogue[..], &[vec![1], vec![253]]].concat();
        es.push(Entry {
            path: pending.clone(),
            item: vec![0x80],
        });
        es.push(Entry {
            path: pending,
            item: fmp12::write::encode(&Item::Kv {
                key: fx.city,
                data: 0x1e1u32.to_be_bytes().to_vec(),
            }),
        });
        fmp12::write::sort(&mut es);
        let stream = store::stream(es.iter(), catalogue.len());
        assert_eq!(
            t.run(&mut a, 0x0D, &upload_stack(&catalogue, 2, &[], &stream)),
            DONE
        );
        // A value set (captured: `[4].[1]` key 0 = `01 02`), and a removal.
        let put =
            hex("0000000000000000000000000000000000000000 ffff 00 0102 0002 01 0104010101 00 06");
        assert_eq!(t.run(&mut a, 0x0D, &put), DONE);
        assert_eq!(
            t.run(
                &mut a,
                0x0D,
                &upload_stack(&[vec![4], vec![1], vec![0]], 0, &[], &[])
            ),
            DONE
        );
        // Other sessions may not upload structure without full access.
        let mut u = Session::new(SALT);
        t.open(&mut u);
        t.login(&mut u, "user", "test123");
        assert_eq!(t.run(&mut u, 0x0D, &put), code(err::NO_PRIVILEGE));

        // `0x49` UPDATE_TABLE: an empty reply; the pending change is done.
        let mut st = Push::default();
        st.key(std::slice::from_ref(&tp));
        assert_eq!(t.run(&mut a, 0x49, &st.done()), Vec::<u8>::new());

        // Another session downloads the catalogue and sees the new field.
        let r = t.download(&mut b, &catalogue);
        let name = fmp12::save::encode_text("Note");
        assert!(r.windows(name.len()).any(|w| w == name));

        // On disk, read back with BaseCraft.
        let f = fmp12::File::open(&path).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(f.unreached_leaves(), 0);
        let tables = fmp12::schema::tables(&f).unwrap_or_default();
        let table = tables
            .iter()
            .find(|x| x.id == fx.table)
            .unwrap_or_else(|| panic!());
        assert_eq!(table.fields[&note].name, "Note");
        assert!(!table.fields.contains_key(&fx.city));
        let recs = fmp12::schema::records(&f, table).unwrap_or_default();
        assert_eq!(recs[&1][&fx.name], "Ada");
        assert!(recs.values().all(|r| !r.contains_key(&fx.city)));
        let es = fmp12::write::entries(&f).unwrap_or_default();
        let city_index = [tp.clone(), vec![1], fmp12::save::path_elem(fx.city)];
        assert!(
            !es.iter()
                .any(|e| e.path.starts_with(&city_index) || e.path.contains(&vec![253]))
        );
        let st = t.host.files[0]
            .lock_store()
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(st.len_int(&[tp.clone(), vec![5], vec![1]], 252), 1);
        assert_eq!(st.value(&[vec![4], vec![1]], 0), None);
    }

    #[test]
    fn schema_queries() {
        let t = setup("schemaq");
        let mut s = Session::new(SALT);
        t.open(&mut s);
        t.login(&mut s, "Admin", "test123");
        let comp = |p: &[u8]| p.iter().flat_map(|c| [1, *c]).collect::<Vec<u8>>();
        let kv = |k: u32, v: Vec<u8>| fmp12::write::encode(&Item::Kv { key: k, data: v });
        // Builds a program (find.md §2) and returns the reply's stream.
        let run = |s: &mut Session, steps: Vec<Vec<u8>>, input: &[u8]| {
            let mut b = vec![0x80, 0x20, 1, 0x80];
            for (n, items) in steps.iter().enumerate() {
                b.extend([0x20, n as u8 + 1, 0x80]);
                b.extend(items);
                b.push(0x40);
            }
            b.push(0x40);
            b.extend(input);
            b.push(0x40);
            let mut st = Push::default();
            st.data(&b).raw(&[0; 16]).u16(0xffff).u8(0);
            let r = t.run(s, 0x56, &st.done());
            let n =
                u32::from_be_bytes(r[r.len() - 23..r.len() - 19].try_into().unwrap_or_default());
            r[..n as usize].to_vec()
        };
        let st = t.host.files[0]
            .lock_store()
            .unwrap_or_else(|e| panic!("{e}"));
        let tp = t.table();
        let last = st.value(std::slice::from_ref(&tp), 0).unwrap_or_default();
        drop(st);
        // `0x2A` value `[T]` key 0 into `[3].[1]`, `0x29` does `[T]` exist,
        // does `[38]` exist: as captured, `02 00 01 xx` values.
        let mut path_t = vec![tp.len() as u8];
        path_t.extend(&tp);
        let value = [
            kv(0, vec![0x2a]),
            kv(1, [path_t.clone(), vec![1, 0]].concat()),
            kv(2, comp(&[3, 1])),
        ]
        .concat();
        let exists =
            |p: Vec<u8>, d: u8| [kv(0, vec![0x29]), kv(1, p), kv(2, comp(&[3, d]))].concat();
        let r = run(
            &mut s,
            vec![value, exists(path_t, 2), exists(comp(&[38]), 3)],
            &[],
        );
        let mut want = vec![0x80, 0x20, 1, 0x80];
        want.extend(kv(0, last));
        want.extend([
            0x40, 0x20, 2, 0x80, 2, 0, 1, 1, 0x40, 0x20, 3, 0x80, 2, 0, 1, 0, 0x40, 0x40,
        ]);
        assert_eq!(r, want);
        // `0x2B`: two new layout ids in a row, as captured (`02 0a 01 04`).
        let alloc = [
            kv(0, vec![0x2b]),
            kv(10, vec![1, 4]),
            kv(11, vec![]),
            kv(13, comp(&[3, 1])),
            kv(14, comp(&[3, 2])),
        ]
        .concat();
        let ids: Vec<u8> = (0..2)
            .map(|_| run(&mut s, vec![alloc.clone()], &[])[7])
            .collect();
        assert_eq!(ids[1], ids[0] + 1);
        // `0x28`: copies `[2].[1]`'s children under `[25].[5]` (a font).
        let font = [
            0x20, 2, 0x80, 0x20, 1, 0x80, 0x28, 0x80, 0x05, 0x80, 0x04, 0x03, 0x0e, 0x3b, 0x32,
            0x35, 0x37, 0x3b, 0x40, 0x40, 0x40,
        ];
        let insert = [
            kv(0, vec![0x28]),
            kv(1, comp(&[2, 1])),
            kv(2, comp(&[25, 5])),
        ]
        .concat();
        assert_eq!(run(&mut s, vec![insert], &font), [0x80, 0x40]);
        let st = t.host.files[0]
            .lock_store()
            .unwrap_or_else(|e| panic!("{e}"));
        let tahoma = fmp12::save::encode_text("Tahoma");
        assert_eq!(
            st.value(&[vec![25], vec![5], vec![0x80, 5]], 3),
            Some(tahoma)
        );
    }

    /// A stored calculation added in Manage Database: `UPDATE_TABLE`
    /// computes it, and the UNLOCK of `[T].[5]` carries a `0x201` message on
    /// `[T].[5]` in its back channel (schema.md §4).
    #[test]
    fn stored_calculation_computed_and_announced() {
        let t = setup("storedcalc");
        let mut a = Session::new(SALT);
        t.open(&mut a);
        t.login(&mut a, "Admin", "test123");
        t.run(&mut a, 0x3F, &hex("ffffffff 00000001 00000000 06 fffffffd"));
        let tp = t.table();
        let catalogue = vec![tp.clone(), vec![3]];
        let path = t.dir.join("Test.fmp12");
        let file = fmp12::File::open(&path).unwrap_or_else(|e| panic!("{e}"));
        let mut ed = fmp12::schema_edit::Editor::open(&file).unwrap_or_else(|e| panic!("{e}"));
        let up = ed
            .add_field(
                t.fx.table,
                &fmp12::schema_edit::FieldSpec::calculated(
                    "Up",
                    fmp12::schema::DataType::Text,
                    "Upper ( Name )",
                ),
            )
            .unwrap_or_else(|e| panic!("{e}"));
        let edited = ed
            .finish()
            .and_then(fmp12::File::from_bytes)
            .unwrap_or_else(|e| panic!("{e}"));
        let mut es: Vec<Entry> = fmp12::write::entries(&edited)
            .unwrap_or_default()
            .into_iter()
            .filter(|e| e.path.starts_with(&catalogue))
            .collect();
        let pending = [&catalogue[..], &[vec![1], vec![253]]].concat();
        es.push(Entry {
            path: pending.clone(),
            item: vec![0x80],
        });
        es.push(Entry {
            path: pending,
            item: fmp12::write::encode(&Item::Kv {
                key: up,
                data: 0xc0u32.to_be_bytes().to_vec(),
            }),
        });
        fmp12::write::sort(&mut es);
        let stream = store::stream(es.iter(), catalogue.len());
        assert_eq!(
            t.run(&mut a, 0x0D, &upload_stack(&catalogue, 2, &[], &stream)),
            DONE
        );
        let mut st = Push::default();
        st.key(std::slice::from_ref(&tp));
        assert_eq!(t.run(&mut a, 0x49, &st.done()), Vec::<u8>::new());
        let values = t.host.files[0]
            .lock_store()
            .ok()
            .and_then(|s| s.values(&tp, up))
            .map(|v| v.2.into_values().collect::<Vec<_>>());
        assert_eq!(
            values,
            Some(vec!["ADA".into(), "GRACE".into(), "ALAN".into()])
        );
        assert!(a.back.is_empty());
        let records = vec![tp.clone(), vec![5]];
        let mut st = Push::default();
        st.u64(0).key(&records);
        st.u32(t.host.files[0].id).u32(4).u16(9);
        t.run(&mut a, 0x3E, &st.done());
        assert_eq!(
            a.back,
            notify::message(notify::RECORD_EDIT, 1, -3, &records)
        );
    }

    #[test]
    fn small_commands() {
        let t = setup("small");
        let mut s = Session::new(SALT);
        t.open(&mut s);
        assert_eq!(
            t.run(&mut s, 0x3F, &hex("ffffffff 00000001 00000000 06 fffffffd")),
            [0, 0]
        );
        let r = t.run(&mut s, 0x52, &[]);
        // The key's length follows the time (shortest form): its length,
        // the key, then the length plus one.
        let n = r[0] as usize;
        assert!((1..=8).contains(&n), "{r:02x?}");
        assert_eq!((r.len(), r[n + 1] as usize), (n + 2, n + 1));
        t.login(&mut s, "Admin", "test123");
        assert_eq!(
            t.run(&mut s, 0x67, &hex("00000006 00000001 00000003")),
            [0, 0, 0, 0x15]
        );
        // Perform Script on Server of a script the file does not have:
        // empty result, error 104 on top.
        assert_eq!(
            t.run(
                &mut s,
                0x1E,
                &hex("0000000000000000 22 00000001 010102 0000")
            ),
            hex("00000000 00000000 0068")
        );
        // Unknown opcode: error 3, nothing else.
        assert_eq!(t.run(&mut s, 0x7E, &[1, 2, 3]), [0, 3]);
        // Unknown file.
        let mut st = Push::default();
        st.raw(&[0; 12]).text("Nope.fmp12").text("host").u16(8);
        let r = perform(&t.host, &mut s, "h", "t", &frame(0x4E, 0, &st.done()));
        assert_eq!(r[r.len() - 2..], err::NO_FILE.to_be_bytes());
    }

    /// Scripts 1 Echo, 2 Records, 3 UI written into the test file.
    fn with_scripts(tag: &str) -> T {
        use fmp12::scripts::{Calc, FieldRef, Script, Step, StepParams, id};
        let (dir, fx) = common::build(tag);
        let path = dir.join("Test.fmp12");
        let file = fmp12::File::open(&path).unwrap_or_else(|e| panic!("{e}"));
        let names = fmp12::calc::FileNames::load(&file).unwrap_or_else(|e| panic!("{e}"));
        let calc = |s: &str| {
            Some(Calc(
                fmp12::calc::compile(s, 0, &names)
                    .unwrap_or_else(|e| panic!("{e}"))
                    .tokens,
            ))
        };
        let to = fmp12::graph::table_occurrences(&file)
            .unwrap_or_else(|e| panic!("{e}"))
            .iter()
            .find(|o| o.base_table == fx.table)
            .map_or(0, |o| o.id);
        let step = |id: u16, params: StepParams| {
            let mut s = Step::new(id);
            if params != StepParams::None {
                s.params = params;
            }
            s
        };
        let exit = |c: &str| step(id::EXIT_SCRIPT, StepParams::ExitScript(calc(c)));
        let script = |id: u32, name: &str, steps: Vec<Step>| Script {
            id,
            name: name.into(),
            options: 8,
            steps,
        };
        let set_name = StepParams::SetField {
            field: Some(FieldRef {
                to,
                field: fx.name,
                repetition: 1,
            }),
            value: calc("\"Srv\" & Get ( ScriptParameter )"),
            repetition: None,
        };
        let list = vec![
            script(
                1,
                "Echo",
                vec![exit(
                    "\"p=\" & Get ( ScriptParameter ) & \" \" & Get ( AccountName )",
                )],
            ),
            script(
                2,
                "Records",
                vec![
                    step(id::NEW_RECORD, StepParams::None),
                    step(id::SET_FIELD, set_name),
                    step(id::COMMIT, StepParams::None),
                    exit("Get ( TotalRecordCount )"),
                ],
            ),
            script(
                3,
                "UI",
                vec![
                    step(id::SHOW_CUSTOM_DIALOG, StepParams::None),
                    step(
                        id::SET_VARIABLE,
                        StepParams::SetVariable {
                            name: "$a".into(),
                            value: calc("Get ( LastError )"),
                            repetition: None,
                        },
                    ),
                    exit("$a"),
                ],
            ),
            script(
                4,
                "Find",
                vec![
                    step(
                        id::ENTER_FIND_MODE,
                        StepParams::Find {
                            pause: false,
                            restore: false,
                            requests: vec![],
                        },
                    ),
                    step(
                        id::SET_FIELD,
                        StepParams::SetField {
                            field: Some(FieldRef {
                                to,
                                field: fx.name,
                                repetition: 1,
                            }),
                            value: calc("\"Ada\""),
                            repetition: None,
                        },
                    ),
                    step(
                        id::PERFORM_FIND,
                        StepParams::Find {
                            pause: false,
                            restore: false,
                            requests: vec![],
                        },
                    ),
                    exit("Get ( FoundCount )"),
                ],
            ),
            script(5, "Where", vec![exit("Get ( LayoutName )")]),
            script(
                6,
                "Nested",
                vec![
                    step(
                        164,
                        StepParams::PerformScript {
                            script: Some(1),
                            parameter: calc("\"in\""),
                        },
                    ),
                    exit("Get ( ScriptResult )"),
                ],
            ),
        ];
        // A second layout, the one File Options opens on.
        let mut ed = fmp12::schema_edit::Editor::open(&file).unwrap_or_else(|e| panic!("{e}"));
        let start = ed.new_layout(to, "Start").unwrap_or_else(|e| panic!("{e}"));
        let mut bytes = ed.finish().unwrap_or_else(|e| panic!("{e}"));
        let options = fmstore::file_options::FileOptions {
            flags: fmstore::file_options::Flags {
                switch_layout: true,
                ..Default::default()
            },
            open_layout: Some(start),
            ..Default::default()
        };
        fmstore::file_options::write_file_options(&mut bytes, &options, Default::default())
            .unwrap_or_else(|e| panic!("{e}"));
        let file = fmp12::File::from_bytes(bytes).unwrap_or_else(|e| panic!("{e}"));
        let bytes =
            fmp12::scripts_save::save_scripts(&file, &list).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(&path, bytes).unwrap_or_else(|e| panic!("{e}"));
        let host = Host::open_dir(&dir, || 0x8786_5d2f).unwrap_or_else(|e| panic!("{e}"));
        T {
            host: Arc::new(host),
            fx,
            dir,
        }
    }

    /// `0x1E` request: 8 zero octets, the parameter, the script key, the
    /// wait flag on top (scripts.md §1).
    fn psos(script: u32, parameter: &str, wait: bool) -> Vec<u8> {
        Push::default()
            .raw(&[0; 8])
            .text(parameter)
            .key(&[fmp12::save::path_elem(script)])
            .u16(u16::from(!wait))
            .done()
    }

    #[test]
    fn perform_script_on_server() {
        let t = with_scripts("psos");
        let mut s = Session::new(SALT);
        t.open(&mut s);
        t.run(&mut s, 0x3F, &hex("ffffffff 00000001 00000000 06 fffffffb"));
        t.login(&mut s, "Admin", "test123");
        let reply = |r: &[u8]| {
            let mut p = Pop::new(r);
            let e = p.u16().unwrap_or(9999);
            (p.text().unwrap_or_default(), e, p.u32())
        };
        // Wait: the result and the last error come back; the back channel
        // ends with the end-of-script message.
        let r = t.run(&mut s, 0x1E, &psos(1, "abc", true));
        assert_eq!(reply(&r), ("p=abc Admin".into(), 0, Some(0)));
        let done = notify::message(crate::scripts::SCRIPT_DONE, 1, -5, &[]);
        assert_eq!(std::mem::take(&mut s.back), done);
        // A step FileMaker Server does not run: error 3, the script goes on.
        let r = t.run(&mut s, 0x1E, &psos(3, "", true));
        assert_eq!(reply(&r).0, "3");
        s.back.clear();
        // Records: saved to disk, announced to the caller.
        let r = t.run(&mut s, 0x1E, &psos(2, "1", true));
        assert_eq!(reply(&r), ("4".into(), 0, Some(0)));
        let key = vec![t.table(), vec![5], fmp12::save::path_elem(4)];
        let new = notify::message(notify::RECORD_NEW, 1, -5, &key);
        assert_eq!(s.back, [new, done.clone()].concat());
        s.back.clear();
        let db = engine::Database::load_as(
            &fmp12::File::open(t.dir.join("Test.fmp12")).unwrap_or_else(|e| panic!("{e}")),
            "Admin",
            "test123",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let tb = db.table(t.fx.table).unwrap_or_else(|| panic!("no table"));
        assert_eq!(tb.records.len(), 4);
        assert_eq!(
            tb.records[3].values.get(&t.fx.name).map(String::as_str),
            Some("Srv1")
        );
        // The session starts on File Options' layout.
        let r = t.run(&mut s, 0x1E, &psos(5, "", true));
        assert_eq!(reply(&r).0, "Start");
        s.back.clear();
        // A nested Perform Script on Server gives its result.
        let r = t.run(&mut s, 0x1E, &psos(6, "", true));
        assert_eq!(reply(&r), ("p=in Admin".into(), 0, Some(0)));
        s.back.clear();
        // A find on a field with no index: 0x205 on its definition, once.
        let r = t.run(&mut s, 0x1E, &psos(4, "", true));
        assert_eq!(reply(&r), ("1".into(), 0, Some(0)));
        let def = vec![
            t.table(),
            vec![3],
            vec![5],
            fmp12::save::path_elem(t.fx.name),
        ];
        let idx = notify::message(crate::scripts::INDEXED, 1, -5, &def);
        assert_eq!(std::mem::take(&mut s.back), [idx, done.clone()].concat());
        t.run(&mut s, 0x1E, &psos(4, "", true));
        assert_eq!(std::mem::take(&mut s.back), done);
        // A script the account has no access to does not run.
        let mut v = t.session("view");
        let r = t.run(&mut v, 0x1E, &psos(1, "abc", true));
        assert_eq!(reply(&r), (String::new(), 9, Some(0)));
        // maxPSOS (ADM-01): 0 refuses every run with 812; nothing runs.
        t.host.set_max_psos(0);
        let r = t.run(&mut s, 0x1E, &psos(2, "1", true));
        assert_eq!(reply(&r), (String::new(), 812, Some(0)));
        assert_eq!(std::mem::take(&mut s.back), done);
        t.host.set_max_psos(1);
        // No wait: an empty reply at once; the script runs on its own.
        let r = t.run(&mut s, 0x1E, &psos(2, "2", false));
        assert_eq!(r, [0; 10]);
        assert!(s.back.is_empty());
        for _ in 0..200 {
            let n = t.host.files[0]
                .lock_store()
                .map_or(0, |st| st.all_records(&t.table()).len());
            if n == 5 {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("the no-wait script did not save its record");
    }

    /// A `QUERY` stack: steps `[1].[n]` and the input nodes (find.md §2).
    fn query_stack(steps: &[Vec<u8>], input: &[u8]) -> Vec<u8> {
        let mut b = vec![0x80, 0x20, 1, 0x80];
        for (n, items) in steps.iter().enumerate() {
            b.extend([0x20, n as u8 + 1, 0x80]);
            b.extend(items);
            b.push(0x40);
        }
        b.push(0x40);
        b.extend(input);
        b.push(0x40);
        let mut st = Push::default();
        st.data(&b).raw(&[0; 16]).u16(0xffff).u8(0);
        st.done()
    }

    fn step(items: &[(u32, &[u8])]) -> Vec<u8> {
        items
            .iter()
            .flat_map(|(key, d)| {
                fmp12::write::encode(&Item::Kv {
                    key: *key,
                    data: d.to_vec(),
                })
            })
            .collect()
    }

    /// The insert step: the children of `[2].[1]` into the file node `dest`.
    fn insert_stack(dest: &[u8]) -> Vec<u8> {
        let steps = [step(&[(0, &[0x28]), (1, &[1, 2, 1, 1]), (2, dest)])];
        let node = [
            0x20, 2, 0x80, 0x20, 1, 0x80, 0x28, 0x80, 0x05, 0x80, 0x04, 0x03, 0x0e, 0x3b, 0x32,
            0x35, 0x37, 0x3b, 0x40, 0x40, 0x40,
        ];
        query_stack(&steps, &node)
    }

    impl T {
        fn lock_record(&self, s: &mut Session, rec: u8) -> Vec<u8> {
            let id = self.host.files[0].id;
            let mut st = Push::default();
            st.u64(1).u32(u32::MAX).u8(1);
            st.key(&[self.table(), vec![5], vec![rec]]);
            st.u32(id).u32(id).u32(3).u16(9);
            self.run(s, 0x3C, &st.done())
        }

        /// `0x0E` of record `rec` with City `city` and count `count`.
        fn upload_city(&self, s: &mut Session, rec: u8, city: &str, count: u8) {
            let mut b = vec![0x20, rec, 0x80];
            b.extend(step(&[(self.fx.city, &fmp12::save::encode_text(city))]));
            b.extend([0x02, 0xfc, 0x01, count, 0x40, 0x40]);
            let mut st = Push::default();
            st.data(&b).raw(&[0; 16]).u16(0xffff).u32(0x82);
            st.key(&[self.table(), vec![5]]);
            assert_eq!(self.run(s, 0x0E, &st.done()), DONE);
        }

        /// `0x46` of the edited record `rec` of the table spelled `tp`.
        fn commit_record(&self, s: &mut Session, tp: &[u8], rec: u8) -> Vec<u8> {
            let mut b = vec![0x80];
            store::push_code(tp, &mut b);
            b.extend([0x80, 0x20, 0x05, 0x80, 0x20, rec, 0x80]);
            for e in store::id_set_entries(&[], &[self.fx.city].into()) {
                b.extend(e.item);
            }
            b.extend([0x40; 4]);
            let mut st = Push::default();
            st.data(&b).raw(&[0; 16]).u16(0xffff).u16(1).u32(3);
            self.run(s, 0x46, &st.done())
        }

        fn city(&self, rec: u8) -> String {
            let st = self.host.files[0].lock_store();
            st.ok()
                .and_then(|st| st.value(&[self.table(), vec![5], vec![rec]], self.fx.city))
                .map(|v| fmp12::text(&v))
                .unwrap_or_default()
        }
    }

    /// An upload whose key is empty names the whole file: refused.
    #[test]
    fn empty_upload_key_refused() {
        let t = setup("emptykey");
        let mut s = t.session("Admin");
        let before = t.on_disk();
        assert_ne!(t.run(&mut s, 0x0D, &[0; 64]), DONE);
        let replace = upload_stack(&[], 0x82, &[], &[0x80, 0x20, 9, 0x80, 0x40, 0x40]);
        assert_ne!(t.run(&mut s, 0x5B, &replace), DONE);
        t.run(&mut s, 0x56, &insert_stack(&[]));
        // `[2]`, the file's own node, cannot be deleted either.
        let gone = upload_stack(&[vec![2]], 0, &[], &[]);
        assert_ne!(t.run(&mut s, 0x0D, &gone), DONE);
        assert!(t.on_disk() == before);
    }

    /// A step whose destination is an empty path gives no result; it does
    /// not end the thread with the file locked.
    #[test]
    fn query_with_empty_destination() {
        let t = setup("emptydest");
        let mut s = t.session("Admin");
        for op in [0x29, 0x2A] {
            let q = query_stack(&[step(&[(0, &[op]), (1, &[1, 2, 1, 0]), (2, &[])])], &[]);
            assert_eq!(t.run(&mut s, 0x56, &q)[..2], [0x80, 0x40]);
        }
        let alloc = step(&[(0, &[0x2B]), (10, &[1, 4]), (13, &[]), (14, &[1, 9])]);
        let r = t.run(&mut s, 0x56, &query_stack(&[alloc], &[]));
        assert_eq!(r[..2], [0x80, 0x40]);
    }

    /// Without full access an account changes neither the structure nor
    /// the accounts, whichever command carries the change.
    #[test]
    fn structure_changes_need_full_access() {
        let t = setup("needfull");
        let mut s = t.session("user");
        let before = t.on_disk();
        let refused = err::NO_PRIVILEGE.to_be_bytes();
        // Accounts `[23].[1].[5]`.
        let r = t.run(&mut s, 0x56, &insert_stack(&[1, 23, 1, 1, 1, 5]));
        assert_eq!(r, refused);
        let mut st = Push::default();
        st.key(&[t.table()]);
        assert_eq!(t.run(&mut s, 0x49, &st.done()), refused);
        // A record commit under `[23].[5]`, which is no table.
        let mut st = Push::default();
        st.data(&[0x20, 1, 0x80, 0x01, 1, 9, 0x40, 0x40])
            .raw(&[0; 16]);
        st.u16(0xffff).u32(0x82).key(&[vec![23], vec![5]]);
        assert_eq!(t.run(&mut s, 0x0E, &st.done()), DONE);
        assert_ne!(t.commit_record(&mut s, &[23], 1), DONE);
        assert!(t.on_disk() == before);
        // The same insert with full access is carried out.
        let mut a = t.session("Admin");
        let r = t.run(&mut a, 0x56, &insert_stack(&[1, 25, 1, 5]));
        assert_eq!(r[..2], [0x80, 0x40]);
        assert!(t.on_disk() != before);
    }

    /// A session whose lock went with its TCP connection does not
    /// overwrite what another session changed or is changing.
    #[test]
    fn commit_after_a_lost_lock() {
        let t = setup("lostlock");
        let (mut a, mut b) = (t.session("Admin"), t.session("Admin"));
        let tp = t.table();
        assert_eq!(t.lock_record(&mut a, 2)[..2], [1, 0]);
        a.park(&t.host);
        assert_eq!(t.lock_record(&mut b, 2)[..2], [1, 0]);
        // B is editing the record.
        t.upload_city(&mut a, 2, "Aville", 1);
        assert_ne!(t.commit_record(&mut a, &tp, 2), DONE);
        assert_eq!(t.city(2), "Arlington");
        // B has changed it.
        t.upload_city(&mut b, 2, "Bville", 1);
        assert_eq!(t.commit_record(&mut b, &tp, 2), DONE);
        t.upload_city(&mut a, 2, "Aville", 1);
        assert_ne!(t.commit_record(&mut a, &tp, 2), DONE);
        assert_eq!(t.city(2), "Bville");
        // Locked again (the reply has the new count), A's change goes in.
        assert_eq!(t.lock_record(&mut a, 2)[..2], [1, 1]);
        t.upload_city(&mut a, 2, "Aville", 2);
        assert_eq!(t.commit_record(&mut a, &tp, 2), DONE);
        assert_eq!(t.city(2), "Aville");
        // A lost lock on a record nobody touched does no harm.
        assert_eq!(t.lock_record(&mut a, 3)[..2], [1, 0]);
        a.park(&t.host);
        t.upload_city(&mut a, 3, "Cville", 1);
        assert_eq!(t.commit_record(&mut a, &tp, 3), DONE);
        // A record deleted meanwhile, its count still 0, stays deleted.
        assert_eq!(t.lock_record(&mut a, 1)[..2], [1, 0]);
        a.park(&t.host);
        let mut st = Push::default();
        let list = [&[0x80, 0x28][..], &tp, &[0x80, 0x20, 5, 0x80, 1, 1, 3]].concat();
        st.data(&[&list[..], &[0x40; 3]].concat()).raw(&[0; 16]);
        st.u16(0xffff).u16(1).u32(3);
        assert_eq!(t.run(&mut b, 0x46, &st.done()), DONE);
        t.upload_city(&mut a, 1, "Aville", 1);
        let r = t.commit_record(&mut a, &tp, 1);
        assert_eq!(r, err::MODIFIED.to_be_bytes());
        assert_eq!(t.city(1), "");
    }

    /// A commit refused for the account's rights leaves the lost lock
    /// noted: the next one is still compared with what others changed.
    #[test]
    fn refused_commit_keeps_the_lost_lock() {
        let t = setup("lostrights");
        let (mut a, mut b) = (t.session("nocity"), t.session("Admin"));
        let tp = t.table();
        assert_eq!(t.lock_record(&mut a, 2)[..2], [1, 0]);
        a.park(&t.host);
        t.upload_city(&mut a, 2, "Aville", 1);
        assert_eq!(t.commit_record(&mut a, &tp, 2), code(err::NO_PRIVILEGE));
        t.upload_city(&mut b, 2, "Bville", 1);
        assert_eq!(t.commit_record(&mut b, &tp, 2), DONE);
        t.upload_city(&mut a, 2, "Bville", 1);
        assert_eq!(t.commit_record(&mut a, &tp, 2), code(err::MODIFIED));
    }

    /// The address of a session is kept while the session is live or
    /// parked, and forgotten after.
    #[test]
    fn addresses_go_with_their_sessions() {
        let t = setup("addresses");
        let mut c = crate::Config::new("test-host".into(), t.host.clone());
        let s = || crate::shared(Session::new(SALT));
        if let (Ok(l), Ok(p), Ok(a)) = (c.live.get_mut(), c.parked.get_mut(), c.addresses.get_mut())
        {
            l.insert(1, s());
            p.insert(2, (Instant::now(), s()));
            a.extend([1, 2, 3].map(|id| (id, std::net::Ipv4Addr::LOCALHOST.into())));
        }
        c.purge_parked();
        let known = [1, 2, 3].map(|id| c.issued_to(id, std::net::Ipv4Addr::LOCALHOST.into()));
        assert_eq!(known, [true, true, false]);
    }

    /// A key of many components is paid for each entry read under it.
    #[test]
    fn upload_under_a_deep_key_refused() {
        let t = setup("deepkey");
        let mut s = t.session("user");
        let mut st = Push::default();
        st.data(&[0x80].repeat(100_000)).raw(&[0; 16]).u16(0xffff);
        st.u32(0x82).key(&vec![vec![7]; 127]);
        let r = t.run(&mut s, 0x0E, &st.done());
        assert_eq!(r, err::UNAVAILABLE.to_be_bytes());
    }

    /// An account that writes records adds the fonts its text needs, as
    /// FileMaker Pro does for it: the font, then the catalogue with it. It
    /// changes or drops none, and one that only views adds none.
    #[test]
    fn fonts_of_a_writing_account() {
        let t = setup("fonts");
        let (mut s, mut v) = (t.session("user"), t.session("view"));
        let refused = err::NO_PRIVILEGE.to_be_bytes();
        let font = insert_stack(&[1, 25, 1, 5]);
        let steps = [step(&[(0, &[0x28]), (1, &[1, 2, 1, 1]), (2, &[1, 25])])];
        let list = [
            0x20, 2, 0x80, 0x20, 1, 0x80, 0x20, 5, 0x80, 0x40, 0x40, 0x40,
        ];
        let list = query_stack(&steps, &list);
        let before = t.on_disk();
        assert_eq!(t.run(&mut v, 0x56, &font), refused);
        assert_eq!(t.run(&mut s, 0x56, &list), refused);
        assert!(t.on_disk() == before);
        assert_eq!(t.run(&mut s, 0x56, &font)[..2], [0x80, 0x40]);
        // The same font again would change the file's.
        let before = t.on_disk();
        assert_eq!(t.run(&mut s, 0x56, &font), refused);

        // The catalogue, with 2 and then 3 fonts in its node `[1]`.
        let names = |n: u32| -> Vec<u8> {
            let all = (1..=n).flat_map(|k| step(&[(k, &[k as u8, 7])]));
            let head = [0x80, 0x20, 1, 0x80].into_iter();
            head.chain(all).chain([0x40, 0x40]).collect()
        };
        let up = |s: &mut Session, node: u8, n: u32| {
            let key = [vec![25], vec![node]];
            t.run(s, 0x0D, &upload_stack(&key, 2, &[], &names(n)))
        };
        assert_eq!(up(&mut v, 1, 2), refused);
        assert_eq!(up(&mut s, 5, 2), refused);
        assert!(t.on_disk() == before);
        assert_ne!(up(&mut t.session("Admin"), 1, 2), refused);
        assert_ne!(up(&mut s, 1, 3), refused);
        let before = t.on_disk();
        assert_eq!(up(&mut s, 1, 2), refused);
        assert!(t.on_disk() == before);
    }

    /// A structure lock that went with the TCP connection: what the session
    /// uploads then is refused until it locks the item again.
    #[test]
    fn structure_after_a_lost_lock() {
        let t = setup("lostschema");
        let (mut a, mut b) = (t.session("Admin"), t.session("Admin"));
        let id = t.host.files[0].id;
        let lock = |s: &mut Session, op: u8, key: &[Vec<u8>]| {
            let mut st = Push::default();
            st.u64(1).u32(u32::MAX);
            if op == 0x3C {
                st.u8(0).key(key).u32(id).u32(1).u32(0).u16(9);
            } else {
                st.key(key).u32(id).u32(1).u16(10).u16(9);
            }
            t.run(s, op, &st.done())
        };
        let unlock = |s: &mut Session, key: &[Vec<u8>]| {
            let mut st = Push::default();
            st.u64(1).key(key).u32(id).u32(1).u16(9);
            t.run(s, 0x3E, &st.done());
        };
        let schema = [vec![8]];
        let layout = [vec![4], vec![5], vec![9]];
        let put = upload_stack(&[&layout[..], &[vec![200]]].concat(), 1, b"x", &[]);
        let other = upload_stack(&[vec![4], vec![1], vec![200]], 1, b"x", &[]);
        let mut table = Push::default();
        let table = table.key(&[t.table()]).done();
        let modified = err::MODIFIED.to_be_bytes();
        // The schema lock covers every upload of the dialog.
        assert_eq!(lock(&mut a, 0x3C, &schema), [0, 0]);
        a.park(&t.host);
        let before = t.on_disk();
        assert_eq!(t.run(&mut a, 0x0D, &other), modified);
        assert_eq!(t.run(&mut a, 0x5B, &other), modified);
        assert_eq!(t.run(&mut a, 0x49, &table), modified);
        let font = insert_stack(&[1, 25, 1, 5]);
        assert_eq!(t.run(&mut a, 0x56, &font), modified);
        assert!(t.on_disk() == before);
        // The dialog closed, the session works on.
        unlock(&mut a, &schema);
        assert_eq!(t.run(&mut a, 0x0D, &other), DONE);
        // An item's lock covers that item; an upgrade does not give it back.
        assert_eq!(lock(&mut a, 0x3C, &layout), [0, 0]);
        a.park(&t.host);
        assert_eq!(lock(&mut b, 0x3C, &layout), [0, 0]);
        let conflict = err::LOCK_CONFLICT.to_be_bytes();
        assert_eq!(t.run(&mut a, 0x0D, &put), conflict);
        unlock(&mut b, &layout);
        assert_eq!(lock(&mut a, 0x3D, &layout), [0, 0]);
        assert_eq!(t.run(&mut a, 0x0D, &put), modified);
        assert_eq!(t.run(&mut a, 0x0D, &other), DONE);
        assert_eq!(lock(&mut a, 0x3C, &layout), [0, 0]);
        assert_eq!(t.run(&mut a, 0x0D, &put), DONE);
    }

    /// A paused file takes no write, whichever command carries it.
    #[test]
    fn paused_file_takes_no_write() {
        let t = setup("paused");
        let mut s = t.session("Admin");
        let f = &t.host.files[0];
        assert!(f.act(crate::hosting::Action::Pause).is_some());
        let before = t.on_disk();
        let tp = t.table();
        let put = upload_stack(&[vec![2], vec![200]], 1, b"x", &[]);
        let mut table = Push::default();
        table.key(std::slice::from_ref(&tp));
        let mut serial = Push::default();
        serial.key(std::slice::from_ref(&tp));
        serial.key(&[fmp12::save::path_elem(t.fx.id)]);
        serial.u32(0).u32(0).u32(0);
        for (op, stack) in [
            (0x0D, put.clone()),
            (0x5B, put),
            (0x49, table.done()),
            (0x56, insert_stack(&[1, 25, 1, 5])),
            (0x48, serial.done()),
        ] {
            let r = t.run(&mut s, op, &stack);
            assert_eq!(r, err::FILE_LOCKED.to_be_bytes(), "{op:#x}");
        }
        t.upload_city(&mut s, 2, "Aville", 1);
        assert_ne!(t.commit_record(&mut s, &tp, 2), DONE);
        assert!(t.on_disk() == before);
    }

    /// The pieces of one download are cut from one state of the file, even
    /// when another session commits between two of them.
    #[test]
    fn pieces_of_a_download_are_one_state() {
        let t = setup("pieces");
        let (mut a, mut b) = (t.session("Admin"), t.session("Admin"));
        let node = vec![t.table(), vec![5]];
        let stream = |r: &[u8]| {
            let mut p = Pop::new(r);
            p.raw(3 + 21);
            p.text_raw().unwrap_or_default().to_vec()
        };
        let whole = stream(&t.download(&mut a, &node));
        a.cap = 512 + 40;
        let first = Push::default().raw(&DONE[..22]).u8(0).key(&node).done();
        t.run(&mut a, 0x5A, &first);
        // Not continued, it is not kept.
        let id = t.host.files[0].id;
        let config = crate::Config::new("test-host".into(), t.host.clone());
        let live = crate::shared(a);
        config
            .live
            .lock()
            .unwrap_or_else(|e| panic!("{e}"))
            .insert(1, live.clone());
        for (age, kept) in [(60, true), (0, false)] {
            config.purge_pieces(std::time::Duration::from_secs(age));
            assert_eq!(crate::lock(&live).open[&id].partial.is_some(), kept);
        }
        let mut a = crate::lock(&live);
        let (mut got, mut pos) = (Vec::new(), DONE[4..22].to_vec());
        for n in 0..100 {
            let mut st = Push::default();
            st.raw(&[0; 4]).raw(&pos).u8(0).key(&node);
            let r = t.run(&mut a, 0x5A, &st.done());
            got.extend(stream(&r));
            pos = r[r.len() - 24..r.len() - 6].to_vec();
            if pos == [0; 18] {
                break;
            }
            if n == 0 {
                t.upload_city(&mut b, 1, "A much longer town name", 1);
                assert_eq!(t.commit_record(&mut b, &t.table(), 1), DONE);
            }
        }
        assert_eq!(got, whole);
    }

    /// The store and the shared database come back after a panic under
    /// their locks.
    #[test]
    fn locks_survive_a_panic() {
        let t = setup("poison");
        let host = t.host.clone();
        let r = std::thread::spawn(move || {
            let _db = host.files[0].db.lock();
            let mut st = host.files[0].lock_store().unwrap_or_else(|e| panic!("{e}"));
            st.entries.clear();
            panic!("test panic under the store lock");
        })
        .join();
        assert!(r.is_err());
        let mut s = t.session("Admin");
        assert_eq!(t.city(2), "Arlington");
        let r = t.run(&mut s, 0x47, &[&[2, 0x80, 1, 3][..], &[0; 8]].concat());
        assert_ne!(r, err::UNAVAILABLE.to_be_bytes());
        let ran =
            crate::scripts::transact(&t.host.files[0], s.owner, "Admin", "test123", |db, _| {
                Ok(db.tables.len())
            });
        assert!(ran.is_ok_and(|(n, _)| n == 1));
    }

    /// Every command with one octet changed, cut short or longer (a fixed
    /// sequence): each gets an answer, none ends the thread, and the file
    /// on disk stays a file that opens.
    #[test]
    fn damaged_commands_are_answered() {
        let t = setup("mutate");
        let id = t.host.files[0].id;
        let tp = t.table();
        let rec = vec![tp.clone(), vec![5], vec![2]];
        let key = |k: &[Vec<u8>]| Push::default().raw(&[0; 12]).key(k).done();
        let block = |b: &[u8], more: &[u8]| {
            let mut st = Push::default();
            st.data(b).raw(&[0; 16]).u16(0xffff).raw(more);
            st.done()
        };
        let find = {
            let k = |c: &[u8]| [&[c.len() as u8 + 1, c.len() as u8][..], c].concat();
            let field = k(&fmp12::save::path_elem(t.fx.city));
            let finder = |kind: u8, tail: &[u8]| {
                [&[kind, 1, 3][..], &k(&tp), &field, &[0, 1], tail].concat()
            };
            let pattern = [
                &[0, 3, 3, 0, 4, 1, 3][..],
                &fmp12::save::encode_text("nd"),
                &[0],
            ];
            let input = [
                &[0x20, 2, 0x80, 0x20, 1, 0x80][..],
                &step(&[(1, &finder(8, &pattern.concat()))]),
                &step(&[(2, &finder(2, &[2, 1, 1, 2, 1, 0xff]))]),
                &[0x40, 0x40],
            ]
            .concat();
            let table = [&[tp.len() as u8][..], &tp].concat();
            let path = |a: u8, b: u8| [1, a, 1, b];
            let steps = [
                step(&[
                    (0, &[0x0A]),
                    (1, &path(2, 1)),
                    (2, &path(3, 1)),
                    (5, &table),
                ]),
                step(&[
                    (0, &[0x0B]),
                    (1, &path(3, 1)),
                    (2, &path(3, 2)),
                    (5, &table),
                ]),
                step(&[
                    (0, &[0x13]),
                    (2, &path(3, 3)),
                    (5, &table),
                    (9, &field[1..]),
                ]),
            ];
            query_stack(&steps, &input)
        };
        let record = [&[0x20, 2, 0x80, 0x02, 0xfc, 0x01, 0x01][..], &[0x40, 0x40]].concat();
        let list = [
            &[0x80, 0x28][..],
            &tp,
            &[0x80, 0x20, 5, 0x80, 1, 2, 1, 0x40, 0x40, 0x40],
        ];
        let table_key = Push::default().key(std::slice::from_ref(&tp)).done();
        let lock = {
            let mut st = Push::default();
            st.u64(1).u32(u32::MAX).u8(1).key(&rec);
            st.u32(id).u32(id).u32(3).u16(9);
            st.done()
        };
        let commands: Vec<(u8, Vec<u8>)> = vec![
            (0x4D, vec![0; 40]),
            (
                0x4E,
                Push::default()
                    .raw(&[0; 12])
                    .text("Test.fmp12")
                    .text("h")
                    .u16(8)
                    .done(),
            ),
            (0x3F, hex("ffffffff 00000001 00000000 06 fffffffd")),
            (0x5A, [&DONE[..22], &[0], &key(&rec)[12..]].concat()),
            (0x0F, [&DONE[..22], &[0], &key(&rec[..2])[12..]].concat()),
            (0x3C, lock.clone()),
            (0x3D, [&lock[..], &[0, 9]].concat()),
            (0x3E, key(&rec)),
            (
                0x5C,
                block(&[1, 2], &[&[0], &key(&rec[..2])[12..], &[0]].concat()),
            ),
            (
                0x5C,
                block(&[1, 2, 1], &[&[0], &key(&rec)[12..], &[1]].concat()),
            ),
            (0x57, [&key(&rec)[..], &[0, 0, 0, 1]].concat()),
            (0x61, [&table_key[..], &[1, 1, 2, 0]].concat()),
            (0x56, find),
            (0x56, insert_stack(&[1, 25, 1, 5])),
            (
                0x59,
                block(
                    &[&[0x28][..], &tp, &[0x20, 5, 2, 2, 1, 9]].concat(),
                    &[0; 5],
                ),
            ),
            (
                0x0E,
                block(&record, &[&[0, 0, 0, 0x82], &key(&rec[..2])[12..]].concat()),
            ),
            (0x46, block(&list.concat(), &[0, 1, 0, 0, 0, 3])),
            (0x0D, upload_stack(&rec, 2, &[], &[0x80, 0x01, 9, 9, 0x40])),
            (0x0D, upload_stack(&rec, 1, &[7; 9], &[])),
            (0x47, [&table_key[..], &[0; 8]].concat()),
            (0x48, [&table_key[..], &table_key, &[0; 12]].concat()),
            (0x49, table_key.clone()),
            (0x1E, psos(1, "x", true)),
            (0x5F, vec![0; 48]),
            (0x58, [&table_key[..], &table_key, &[0; 40]].concat()),
        ];
        let mut seed = 0x9e37_79b9_u32;
        let mut random = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed as usize % n
        };
        let mut s = t.session("Admin");
        for (op, stack) in &commands {
            t.run(&mut s, *op, stack);
            for _ in 0..60 {
                let mut m = stack.clone();
                match random(8) {
                    0 => m.truncate(random(stack.len())),
                    1 => drop(m.drain(..random(stack.len()))),
                    2 => m.extend(vec![0; 1 + random(4)]),
                    3 => {
                        let at = random(m.len());
                        for b in m.iter_mut().skip(at).take(4) {
                            *b = 0xff;
                        }
                    }
                    _ => {
                        let at = random(m.len());
                        m[at] ^= 1 << random(8);
                    }
                }
                if !s.logged_in(id) {
                    s = Session::new(SALT);
                    t.open(&mut s);
                    t.login(&mut s, "Admin", "test123");
                }
                assert!(t.run(&mut s, *op, &m).len() < 1 << 22, "{op:#x} {m:02x?}");
            }
        }
        assert!(!t.host.files[0].store.is_poisoned());
        let f = fmp12::File::open(t.dir.join("Test.fmp12")).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(f.unreached_leaves(), 0);
    }

    /// The set "No city" without access to City, the set "View" without
    /// access to the records of any table.
    fn restrict(t: &T) {
        let mut st = t.host.files[0]
            .lock_store()
            .unwrap_or_else(|e| panic!("{e}"));
        for s in st.security.sets.iter_mut() {
            match s.name.as_str() {
                "No city" => {
                    for a in s.tables.values_mut() {
                        a.fields.insert(t.fx.city, NO_ACCESS);
                    }
                }
                "View" => s.records = Some(RecordAccess::NONE),
                _ => {}
            }
        }
    }

    fn holds(reply: &[u8], text: &str) -> bool {
        let t = fmp12::save::encode_text(text);
        reply.windows(t.len()).any(|w| w == t)
    }

    /// `0x5C` of `base`: records by id (kind 0) or values by key (kind 1).
    fn list_of(t: &T, s: &mut Session, base: &[Vec<u8>], kind: u8, list: &[u8]) -> Vec<u8> {
        let mut st = Push::default();
        st.data(list).raw(&[0; 16]).u16(0xffff).u8(0);
        st.key(base).u8(kind);
        t.run(s, 0x5C, &st.done())
    }

    fn comp(p: &[&[u8]]) -> Vec<u8> {
        p.iter()
            .flat_map(|c| [&[c.len() as u8][..], c].concat())
            .collect()
    }

    /// A program of one step, with `input` as its node `[2]`.
    fn ask(t: &T, s: &mut Session, step: &[(u32, Vec<u8>)], input: &[u8]) -> Vec<u8> {
        let mut b = vec![0x80, 0x20, 1, 0x80, 0x20, 1, 0x80];
        for (key, data) in step {
            b.extend(fmp12::write::encode(&Item::Kv {
                key: *key,
                data: data.clone(),
            }));
        }
        b.extend([0x40, 0x40]);
        b.extend(input);
        b.push(0x40);
        let mut st = Push::default();
        st.data(&b).raw(&[0; 16]).u16(0xffff).u8(0);
        t.run(s, 0x56, &st.done())
    }

    /// Every way to read a record's City: the replies of `account`.
    fn city_replies(t: &T, account: &str) -> Vec<(&'static str, Vec<u8>)> {
        let mut s = t.session(account);
        let (tp, city) = (t.table(), fmp12::save::path_elem(t.fx.city));
        let rec = vec![tp.clone(), vec![5], vec![1]];
        let value = [&rec[..], std::slice::from_ref(&city)].concat();
        let mut out = vec![
            ("record", t.download(&mut s, &rec)),
            ("records", t.download(&mut s, &rec[..2])),
            ("table", t.download(&mut s, &rec[..1])),
            ("file", t.download(&mut s, &[])),
            ("value", t.download(&mut s, &value)),
        ];
        let mut st = Push::default();
        st.raw(&DONE[..22]).u8(0).key(&rec);
        out.push(("0x0F", t.run(&mut s, 0x0F, &st.done())));
        let ids = [0x80, 0, 1, 0x40];
        out.push(("list", list_of(t, &mut s, &rec[..2], 0, &ids)));
        let keys = [&[0x80, 0][..], &city, &[0x40]].concat();
        out.push(("values", list_of(t, &mut s, &rec, 1, &keys)));
        // `0x2A` of the value.
        let step = [
            (0, vec![0x2a]),
            (1, comp(&[&tp, &[5], &[1], &city])),
            (2, comp(&[&[3], &[1]])),
        ];
        out.push(("step 2a", ask(t, &mut s, &step, &[])));
        out
    }

    /// A field without access, and the records of a table that cannot be
    /// viewed, leave the host in no reply; the records' ids do.
    #[test]
    fn values_without_access_stay_on_the_host() {
        let t = setup("read-hidden");
        restrict(&t);
        for (what, r) in city_replies(&t, "user") {
            assert!(holds(&r, "London"), "{what}");
        }
        for (what, r) in city_replies(&t, "nocity") {
            assert!(!holds(&r, "London"), "{what}");
            let whole = ["record", "records", "table", "file", "0x0F", "list"];
            assert_eq!(holds(&r, "Ada"), whole.contains(&what), "{what}");
        }
        for (what, r) in city_replies(&t, "view") {
            assert!(!holds(&r, "London") && !holds(&r, "Ada"), "{what}");
        }
        // The record is there, without values: its marker and two pops.
        let mut v = t.session("view");
        let r = t.download(&mut v, &[t.table(), vec![5], vec![1]]);
        assert_eq!(r[..2], [0x80, 0x40]);
        // Its ids, for the record count.
        let ids = [t.table(), vec![13]];
        let mut a = t.session("Admin");
        assert_eq!(t.download(&mut v, &ids), t.download(&mut a, &ids));

        // Matching the value would tell it: a find on "London", a join, the
        // value list and the index answer as if the field were empty.
        let (tp, city) = (t.table(), fmp12::save::path_elem(t.fx.city));
        let london = fmstore::index::index_key(
            "London",
            fmstore::index::Lang::English,
            fmstore::index::Sub::Whole,
        )
        .unwrap_or_default()
        .remove(0)
        .key;
        let key = |k: &[u8]| [&[k.len() as u8 + 1, k.len() as u8][..], k].concat();
        let finder = [
            vec![0, 1, 0],
            key(&tp),
            key(&city),
            vec![0, 1],
            key(&london),
            vec![1, 0],
        ]
        .concat();
        let request = [
            vec![0x20, 2, 0x80, 0x20, 1, 0x80],
            fmp12::write::encode(&Item::Kv {
                key: 1,
                data: finder,
            }),
            vec![0x40, 0x40],
        ]
        .concat();
        let find = [
            (0, vec![0x0a]),
            (1, comp(&[&[2], &[1]])),
            (2, comp(&[&[3], &[2]])),
            (5, comp(&[&tp])),
        ];
        let list = [
            (0, vec![0x13]),
            (2, comp(&[&[3], &[1]])),
            (5, comp(&[&tp])),
            (9, comp(&[&city])),
        ];
        let index = [tp.clone(), vec![1], city.clone()];
        let mut n = t.session("nocity");
        let hits = |r: &[u8]| r[..6] != [0x80, 0x20, 2, 0x80, 0x40, 0x40];
        assert!(hits(&ask(&t, &mut a, &find, &request)));
        assert!(!hits(&ask(&t, &mut n, &find, &request)));
        let utf8 = |r: &[u8]| r.windows(6).any(|w| w == b"London");
        assert!(utf8(&ask(&t, &mut a, &list, &[])));
        assert!(!utf8(&ask(&t, &mut n, &list, &[])));
        let missing = [&DONE[..22], &[0; 6]].concat();
        assert_ne!(t.download(&mut a, &index), missing);
        assert_eq!(t.download(&mut n, &index), missing);
    }

    /// A program that adds a font, which a limited account may do, reads
    /// no more than another one.
    #[test]
    fn a_new_font_does_not_open_hidden_fields() {
        let t = setup("read-font");
        restrict(&t);
        let (tp, city) = (t.table(), fmp12::save::path_elem(t.fx.city));
        let value = comp(&[&tp, &[5], &[1], &city]);
        let program = query_stack(
            &[
                step(&[(0, &[0x28]), (1, &[1, 2, 1, 1]), (2, &[1, 25, 1, 5])]),
                step(&[(0, &[0x2a]), (1, &value), (2, &[1, 3, 1, 1])]),
            ],
            &[
                0x20, 2, 0x80, 0x20, 1, 0x80, 0x28, 0x80, 0x05, 0x80, 0x04, 0x03, 0x0e, 0x3b, 0x32,
                0x35, 0x37, 0x3b, 0x40, 0x40, 0x40,
            ],
        );
        let r = t.run(&mut t.session("nocity"), 0x56, &program);
        assert_ne!(r, err::NO_PRIVILEGE.to_be_bytes());
        assert!(!holds(&r, "London"));
        let r = t.run(&mut t.session("Admin"), 0x56, &program);
        assert!(holds(&r, "London"));
    }

    /// An account with full access gets each node octet for octet as the
    /// file holds it, whatever the other sets hide; so does one that may
    /// run a script with full access privileges.
    #[test]
    fn full_access_downloads_are_unchanged() {
        let t = with_scripts("read-full");
        let mut before = city_replies(&t, "Admin");
        before.extend(city_replies(&t, "nocity"));
        restrict(&t);
        let admin = city_replies(&t, "Admin");
        assert!(admin == before[..admin.len()]);
        assert!(city_replies(&t, "nocity") != before[admin.len()..]);
        let nodes: BTreeSet<Key> = t.host.files[0]
            .lock_store()
            .map(|st| st.entries.iter().map(|e| e.path.clone()).collect())
            .unwrap_or_else(|e| panic!("{e}"));
        let mut a = t.session("Admin");
        for k in nodes {
            let r = t.download(&mut a, &k);
            let st = t.host.files[0]
                .lock_store()
                .unwrap_or_else(|e| panic!("{e}"));
            let es = st.entries.iter().filter(|e| e.path.starts_with(&k));
            let want = store::stream(es, k.len());
            assert!(r.starts_with(&want), "{}", show(&k));
        }
        if let Ok(mut st) = t.host.files[0].lock_store() {
            st.elevated = vec![1];
        }
        assert!(city_replies(&t, "nocity") == before[admin.len()..]);
    }

    /// The city stored in record 1.
    fn city_of(t: &T) -> Option<String> {
        let st = t.host.files[0]
            .lock_store()
            .unwrap_or_else(|e| panic!("{e}"));
        let rec = [t.table(), vec![5], vec![1]];
        st.value(&rec, t.fx.city).map(|v| fmp12::text(&v))
    }

    /// A client sends the whole record it has: the fields it did not get
    /// keep their values.
    #[test]
    fn a_partial_record_does_not_erase_hidden_fields() {
        let t = setup("read-commit");
        restrict(&t);
        let (id, name, city) = (t.fx.id, t.fx.name, t.fx.city);
        let london = Some("London".to_string());
        let mut n = t.session("nocity");
        t.upload_record(&mut n, 1, &[(id, "1"), (name, "Ada L.")]);
        assert_eq!(t.commit(&mut n, &edited(1, name)), DONE);
        assert_eq!(city_of(&t), london);
        // Said to be cleared, or guessed: it stays, and the reply does not
        // tell whether the guess was right.
        t.upload_record(&mut n, 1, &[(id, "1"), (name, "Ada")]);
        assert_eq!(t.commit(&mut n, &edited(1, city)), DONE);
        assert_eq!(city_of(&t), london);
        for guess in ["Paris", "London"] {
            t.upload_record(&mut n, 1, &[(id, "1"), (name, "Ada"), (city, guess)]);
            assert_eq!(t.commit(&mut n, &edited(1, city)), DONE);
            assert_eq!(city_of(&t), london);
        }
        // The same client, logged in again with full access, still holds
        // the partial record.
        assert_eq!(t.login(&mut n, "Admin", "test123")[..3], [0, 9, 1]);
        t.upload_record(&mut n, 1, &[(id, "1"), (name, "Ada B.")]);
        assert_eq!(t.commit(&mut n, &edited(1, name)), DONE);
        assert_eq!(city_of(&t), london);
        // A field it lists as changed is cleared as before.
        t.upload_record(&mut n, 1, &[(id, "1"), (name, "Ada B.")]);
        assert_eq!(t.commit(&mut n, &edited(1, city)), DONE);
        assert_eq!(city_of(&t), None);
    }

    /// The LOGIN reply names the account, by its id: FileMaker Pro reads its
    /// privilege set there. It is not the set's id + 1.
    #[test]
    fn login_names_the_account() {
        let t = setup("login-key");
        for name in ["Admin", "user", "view", "nocity"] {
            let id = t.host.files[0]
                .lock_store()
                .ok()
                .and_then(|st| {
                    st.security
                        .accounts
                        .iter()
                        .find(|a| a.name == name)
                        .map(|a| a.id)
                })
                .unwrap_or_else(|| panic!("no account"));
            let mut s = Session::new(SALT);
            t.open(&mut s);
            let key = [fmp12::save::path_elem(id)];
            let want = Push::default().u16(9).key(&key).u16(0).done();
            assert_eq!(t.login(&mut s, name, "test123"), want, "{name}");
        }
    }

    /// After Re-Login the client holds records without what was hidden from
    /// the first account: it is told to read them again.
    #[test]
    fn login_again_announces_the_hidden_fields() {
        let t = setup("relogin");
        restrict(&t);
        let mut n = t.session("nocity");
        let mut st = Push::default();
        st.u32(u32::MAX).u32(1).u32(0).u8(1).u32(0xffff_fffd);
        assert_eq!(t.run(&mut n, 0x3F, &st.done()), [0, 0]);
        n.back.clear();
        t.login(&mut n, "Admin", "test123");
        let table = [t.table(), vec![5]];
        assert_eq!(n.back, notify::message(notify::RECORD_EDIT, 1, -3, &table));
        // Nothing was hidden from Admin.
        n.back.clear();
        t.login(&mut n, "nocity", "test123");
        assert!(n.back.is_empty());
    }

    /// Duplicate Record sends the fields the account may not modify, with
    /// the values of the record it copies: accepted, and no other value. A
    /// hidden field is refused whatever its value.
    #[test]
    fn a_duplicated_record_keeps_protected_fields() {
        let t = setup("duplicate");
        let (name, city) = (t.fx.name, t.fx.city);
        let mut n = t.session("nocity");
        let new = [0x01, 0x04, 0x01];
        t.upload_record(&mut n, 4, &[(name, "Ada"), (city, "Paris")]);
        assert_eq!(t.commit(&mut n, &new), code(err::NO_PRIVILEGE));
        t.upload_record(&mut n, 4, &[(name, "Ada"), (city, "London")]);
        assert_eq!(t.commit(&mut n, &new), DONE);
        restrict(&t);
        let mut n = t.session("nocity");
        t.upload_record(&mut n, 5, &[(name, "Ada"), (city, "London")]);
        assert_eq!(
            t.commit(&mut n, &[0x01, 0x05, 0x01]),
            code(err::NO_PRIVILEGE)
        );
    }

    /// Step `12`, asked before the commit of a field validated as unique:
    /// 1 when a record, but for those named, holds the value.
    #[test]
    fn a_value_in_use_is_found() {
        let t = setup("unique");
        let mut s = t.session("user");
        let asked = |s: &mut Session, value: &str, own: u8, found: u8| {
            use fmstore::index::{Lang, Sub, index_key};
            let k = index_key(value, Lang::English, Sub::Whole).unwrap_or_default();
            let k = k.into_iter().next().unwrap_or_else(|| panic!("no key")).key;
            let step = [
                (0, vec![0x12]),
                (1, comp(&[&[2], &[1]])),
                (2, comp(&[&[3], &[1]])),
                (5, comp(&[&t.table()])),
                (9, comp(&[&fmp12::save::path_elem(t.fx.city)])),
                (16, comp(&[&[2], &[2]])),
            ];
            let mut input = vec![0x20, 2, 0x80, 0x20, 1, 0x80, 0x18, k.len() as u8];
            input.extend(k);
            input.extend([0x40, 0x20, 2, 0x80, 1, own, 0, 0x40, 0x40]);
            let r = ask(&t, s, &step, &input);
            // Under [3]: 80 20 01 80 <key 0: the answer> 40 40
            assert_eq!(r[4..10], [2, 0, 1, found, 0x40, 0x40], "{value} {own}");
        };
        asked(&mut s, "London", 9, 1);
        asked(&mut s, "London", 1, 0);
        asked(&mut s, "Paris", 9, 0);
        // `0x55`, which comes first, has nothing to do here.
        assert_eq!(t.run(&mut s, 0x55, &[]), code(0));
    }

    /// The test file rewritten by `edit` before it is hosted.
    fn rebuilt(tag: &str, edit: impl Fn(&mut fmp12::schema_edit::Editor, &common::Fixture)) -> T {
        let (dir, fx) = common::build(tag);
        let path = dir.join("Test.fmp12");
        let file = fmp12::File::open(&path).unwrap_or_else(|e| panic!("{e}"));
        let mut ed = fmp12::schema_edit::Editor::open(&file).unwrap_or_else(|e| panic!("{e}"));
        edit(&mut ed, &fx);
        let bytes = ed.finish().unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(&path, bytes).unwrap_or_else(|e| panic!("{e}"));
        let host = Host::open_dir(&dir, || 0x8786_5d2f).unwrap_or_else(|e| panic!("{e}"));
        let host = Arc::new(host);
        T { host, fx, dir }
    }

    /// Fields that FileMaker Pro may need to compute something else go on
    /// being sent (to verify; docs/admin/security.md §2.10).
    #[test]
    fn fields_the_structure_reads_are_sent() {
        use fmp12::schema::DataType::Text;
        use fmp12::schema_edit::FieldSpec;
        let long = format!("/* {} */ Upper ( City )", "x".repeat(3000));
        for (tag, formula) in [
            ("read-calc", "Upper ( City )"),
            ("read-long", long.as_str()),
            ("read-text", "Evaluate ( \"Upper ( CITY )\" )"),
        ] {
            let t = rebuilt(tag, |ed, fx| {
                ed.add_field(fx.table, &FieldSpec::calculated("Up", Text, formula))
                    .unwrap_or_else(|e| panic!("{e}"));
            });
            restrict(&t);
            for (what, r) in city_replies(&t, "nocity") {
                assert!(holds(&r, "London"), "{tag} {what}");
            }
        }
        // Validated as unique: the client asks the host for duplicates.
        let t = rebuilt("read-unique", |ed, fx| {
            let mut spec = FieldSpec::new("Badge", Text);
            spec.validation.unique = true;
            ed.add_field(fx.table, &spec)
                .unwrap_or_else(|e| panic!("{e}"));
        });
        restrict(&t);
        let mut st = t.host.files[0]
            .lock_store()
            .unwrap_or_else(|e| panic!("{e}"));
        let sess = st
            .security
            .login("view", "test123")
            .unwrap_or_else(|e| panic!("{e:?}"));
        let view = View::new(&mut st, Some(&sess), &BTreeSet::new());
        assert!(view.hides(&t.table(), t.fx.city));
        assert!(!view.hides(&t.table(), t.fx.city + 1));
    }

    /// A match field of a relationship in another hosted file is sent.
    #[test]
    fn fields_other_hosted_files_match_on_are_sent() {
        let (dir, fx) = common::build("read-other");
        let path = dir.join("Test.fmp12");
        let mut bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{e}"));
        let source = fmstore::occurrences::add_source(
            &mut bytes,
            "Contacts file",
            &[fmstore::occurrences::SourcePath::file("test")],
            fmstore::tables::Author {
                user: "",
                account: "",
            },
            Default::default(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let file = fmp12::File::from_bytes(bytes).unwrap_or_else(|e| panic!("{e}"));
        let mut ed = fmp12::schema_edit::Editor::open(&file).unwrap_or_else(|e| panic!("{e}"));
        let to = fmp12::graph::table_occurrences(&file).unwrap_or_default()[0].id;
        let far = ed
            .add_occurrence(fx.table, "Far")
            .unwrap_or_else(|e| panic!("{e}"));
        ed.add_relationship(&fmp12::schema_edit::RelationshipSpec::equal(
            to, fx.name, far, fx.city,
        ))
        .unwrap_or_else(|e| panic!("{e}"));
        ed.set_occurrence_source(far, source, fx.table, "Far")
            .unwrap_or_else(|e| panic!("{e}"));
        let bytes = ed.finish().unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(dir.join("Zeta.fmp12"), bytes).unwrap_or_else(|e| panic!("{e}"));
        let host = Host::open_dir(&dir, || 0x8786_5d2f).unwrap_or_else(|e| panic!("{e}"));
        let host = Arc::new(host);
        assert_eq!(host.files[0].name, "Test.fmp12");
        let t = T { host, fx, dir };
        restrict(&t);
        for (what, r) in city_replies(&t, "nocity") {
            assert!(holds(&r, "London"), "{what}");
        }
    }
}
