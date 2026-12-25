//! basecraft-server: hosts FileMaker files for FileMaker Pro clients over GIOP
//! on port 5003 (NET-01, NET-02, docs/protocol).

pub mod access;
pub mod admin;
pub mod auth;
pub mod backup;
pub mod calc;
pub mod certs;
pub mod console;
pub mod containers;
pub mod dataapi;
pub mod find;
pub mod fm;
pub mod fmsadmin;
pub mod hosting;
pub mod http;
pub mod lockout;
pub mod logs;
pub mod mail;
pub mod notify;
pub mod odata;
pub mod perform;
pub mod rights;
pub mod schedule;
pub mod scripts;
pub mod settings;
pub mod stack;
pub mod store;
pub mod tls;
pub mod tools;
pub mod tunnel;
pub mod web_console;

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::io::{self, BufReader};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use basecraft_wire::Decoder;
use basecraft_wire::giop::{self, Message, MsgType, RequestHeader};
use basecraft_wire::ior::read_ior;

use tls::Link;

/// Largest message body accepted, twice the largest command
/// (interfaces.md §1.4). NET-01 U2: FileMaker Server's own limit is
/// unknown; this one only stops a peer from making us buffer without bound,
/// login or not.
pub const MAX_MESSAGE: usize = 4 << 20;

/// Requests quoting an unknown connection id after which a TCP connection
/// is closed.
const MAX_UNKNOWN: u32 = 5;

/// Default of `--max-body-mb`: 256 MB.
pub const DEFAULT_MAX_BODY: u64 = 256 << 20;

pub struct Config {
    /// Close a connection idle this long (NET-01 B-17: at least 140 s).
    pub idle_timeout: Duration,
    /// Close a connection whose client takes nothing of what it is sent
    /// for this long (interfaces.md §3.5: 30 s for a network call).
    pub write_timeout: Duration,
    /// Server name sent in the `Connect` reply (NET-02 B-4).
    pub server_name: String,
    /// 32 upper-case hex digits (NET-02 B-4).
    pub server_id: String,
    pub host: Arc<hosting::Host>,
    /// Sessions whose TCP connection was lost, by connection id, kept for
    /// `idle_timeout`: FileMaker Pro resumes them on a new TCP connection
    /// (notifications.md §5).
    pub parked: Mutex<HashMap<u32, (Instant, Shared)>>,
    /// Sessions on a TCP connection, by connection id: FileMaker Pro may
    /// send a request for one on another TCP connection (find.md §8).
    pub live: Mutex<HashMap<u32, Shared>>,
    /// The address each of these sessions was opened from: only requests
    /// from there may quote its connection id.
    pub addresses: Mutex<HashMap<u32, IpAddr>>,
    /// TCP connections open on both ports. Past `max_connections`, a new
    /// one is closed at once.
    pub connections: AtomicUsize,
    pub max_connections: usize,
    /// Set: clients that open with a TLS handshake get TLS, the others are
    /// served in clear (NET-14, tls.md).
    pub tls: Option<Arc<rustls::ServerConfig>>,
    /// The HTTPS port announced in `Connect` (http.rs).
    pub https_port: u16,
    /// The HTTPS tunnel (NET-15, `--https-tunnel`): off by default, as on
    /// FileMaker Server; while off, `GET /fms/ws` gets 502.
    pub https_tunnel: bool,
    /// Replies on port 5003 with a body longer than this go out as GIOP
    /// fragments of this size (NET-01 B-22); 0 sends every reply whole, as
    /// FileMaker Pro 26 accepts (containers.md: 1 MB replies).
    pub giop_fragment: usize,
    /// Largest request body the HTTPS port accepts (container uploads
    /// included), in octets.
    pub max_body: u64,
    /// FileMaker Data API sessions (API-01).
    pub data_api: dataapi::State,
    /// Which client addresses may connect (SEC-01).
    pub access: access::Access,
    /// FileMaker Pro session timeout (SEC-01): a client whose privilege set
    /// has "Disconnect user from server when idle" is disconnected after
    /// this long without a command. `None`: never.
    pub client_idle: Option<Duration>,
    /// The server administrator (SEC-05, `--admin`): without one, the
    /// Admin API refuses every login.
    pub admin: Option<admin::Account>,
    /// Admin API sessions and the settings it changes (API-03).
    pub admin_api: admin::State,
    /// Schedules and backups (HOST-03), for the Admin API.
    pub scheduler: Option<Arc<schedule::Scheduler>>,
    /// The settings in force (ADM-01: the file with the command-line
    /// options over it), and the file a change made through the Admin API
    /// is saved to (`--config`).
    pub settings: Mutex<settings::Settings>,
    pub settings_file: Option<std::path::PathBuf>,
    /// The server certificate (SEC-02), replaced through the Admin API.
    pub certs: Option<Arc<certs::Certs>>,
    /// Remote call counters for the statistics logs (ADM-03).
    pub meter: logs::Meter,
}

impl Config {
    /// Whether the session of connection id `id` was opened from address
    /// `from`: on both ports, a request from elsewhere may not quote it.
    fn issued_to(&self, id: u32, from: IpAddr) -> bool {
        self.addresses
            .lock()
            .is_ok_and(|a| a.get(&id) == Some(&from.to_canonical()))
    }

    pub fn new(server_name: String, host: Arc<hosting::Host>) -> Self {
        // ponytail: a new id per run; persist it once the server has a data folder.
        let server_id = format!("{:016X}{:016X}", random_u64(), random_u64());
        Self {
            idle_timeout: Duration::from_secs(150),
            write_timeout: Duration::from_secs(30),
            server_name,
            server_id,
            host,
            parked: Mutex::default(),
            live: Mutex::default(),
            addresses: Mutex::default(),
            connections: AtomicUsize::new(0),
            max_connections: 4_000,
            tls: None,
            https_port: 443,
            https_tunnel: false,
            giop_fragment: 0,
            max_body: DEFAULT_MAX_BODY,
            data_api: dataapi::State::default(),
            access: access::Access::default(),
            client_idle: None,
            admin: None,
            admin_api: admin::State::default(),
            scheduler: None,
            settings: Mutex::default(),
            settings_file: None,
            certs: None,
            meter: logs::Meter::default(),
        }
    }

    /// Changes the settings of `section` (ADM-01): all of `values` or
    /// none, saved to the settings file when there is one. What can
    /// change while the server runs takes effect at once (the FileMaker
    /// Pro connection limit, the Data API switch); the rest at the next
    /// start. Returns the section as it now is.
    pub fn change_settings(
        &self,
        section: &str,
        values: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let mut s = self.settings.lock().map_err(|_| "settings lock poisoned")?;
        let mut next = s.clone();
        next.patch(section, values)?;
        // The file gets only this change, over what it holds: the
        // command-line options in force are for this run only.
        if let Some(f) = &self.settings_file {
            let mut saved = settings::Settings::load(f)?;
            saved.patch(section, values)?;
            saved.save(f)?;
        }
        *s = next;
        self.host.max_clients.store(
            s.int("general", "maxProConnections") as usize,
            std::sync::atomic::Ordering::Relaxed,
        );
        self.admin_api.set_data_api(s.flag("dataAPI", "enabled"));
        self.host.set_max_psos(s.int("general", "maxPSOS") as usize);
        self.host.require_password.store(
            s.flag("security", "requireSecureDB"),
            std::sync::atomic::Ordering::Relaxed,
        );
        self.host.deny_guest.store(
            s.flag("security", "denyGuestAndAutoLogin"),
            std::sync::atomic::Ordering::Relaxed,
        );
        if let Some(sch) = &self.scheduler {
            sch.paused.store(
                !s.flag("general", "useSchedules"),
                std::sync::atomic::Ordering::Relaxed,
            );
        }
        logs::event(
            logs::INFO,
            0,
            &format!("Settings changed: {section} {values}."),
        );
        Ok(s.section(section))
    }

    /// Disconnects the FileMaker Pro session of connection id `conn` after
    /// `grace` (API-03): a GIOP CloseConnection, then its TCP connection
    /// is shut down and the session ends (it is not kept for a
    /// resumption). False when no such session is connected.
    pub fn disconnect(&self, conn: u32, grace: Duration) -> bool {
        let s = if grace.is_zero() {
            self.live.lock().ok().and_then(|mut l| l.remove(&conn))
        } else {
            self.live.lock().ok().and_then(|l| l.get(&conn).cloned())
        };
        let Some(s) = s else { return false };
        let host = self.host.clone();
        let hang_up = move || kick(lock(&s), &host);
        if grace.is_zero() {
            hang_up();
        } else {
            std::thread::spawn(move || {
                std::thread::sleep(grace);
                hang_up();
            });
        }
        true
    }

    /// Ends every session that has file `file` open: connected ones are
    /// disconnected, parked ones closed (a database closed by an
    /// administrator). Returns how many. One that is busy, with a script on
    /// another file for instance, is waited for half a second at most: past
    /// it, it ends as soon as it is free.
    pub fn disconnect_file(&self, file: u32) -> usize {
        let mut all = self.sessions();
        if let Ok(p) = self.parked.lock() {
            all.extend(p.iter().map(|(k, (_, s))| (*k, s.clone())));
        }
        let mut ended = 0;
        let (tx, rx) = std::sync::mpsc::channel();
        for (c, s) in all {
            let Some(g) = try_lock(&s) else {
                let (tx, host) = (tx.clone(), self.host.clone());
                std::thread::spawn(move || {
                    let g = lock(&s);
                    let has = g.has_open(file);
                    if has {
                        kick(g, &host);
                    }
                    let _ = tx.send((c, has));
                });
                continue;
            };
            if g.has_open(file) {
                kick(g, &self.host);
                self.forget(c);
                ended += 1;
            }
        }
        drop(tx);
        let until = Instant::now() + Duration::from_millis(500);
        while let Ok((c, has)) = rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
            if has {
                self.forget(c);
                ended += 1;
            }
        }
        ended
    }

    /// Session `conn`, which ended, is listed no more.
    fn forget(&self, conn: u32) {
        if let Ok(mut l) = self.live.lock() {
            l.remove(&conn);
        }
        if let Ok(mut p) = self.parked.lock() {
            p.remove(&conn);
        }
    }

    /// Ends the sessions parked for longer than `idle_timeout`, and forgets
    /// the addresses of ended ones.
    pub fn purge_parked(&self) {
        let mut gone = Vec::new();
        if let Ok(mut p) = self.parked.lock() {
            p.retain(|_, (since, s)| {
                let keep = since.elapsed() < self.idle_timeout;
                if !keep {
                    gone.push(s.clone());
                }
                keep
            });
        }
        for s in gone {
            let mut s = lock(&s);
            // Not one resumed meanwhile.
            if s.tcp == 0 {
                s.close(&self.host);
            }
        }
        // The addresses of ended sessions go. Lock order: `live`, `parked`,
        // `addresses`.
        if let (Ok(live), Ok(parked), Ok(mut a)) =
            (self.live.lock(), self.parked.lock(), self.addresses.lock())
        {
            a.retain(|id, _| live.contains_key(id) || parked.contains_key(id));
        }
    }

    /// Drops the downloads in pieces not continued for `age`: the next
    /// piece, if it comes, is read from the file again.
    pub fn purge_pieces(&self, age: Duration) {
        for (_, s) in self.sessions() {
            // One that is busy is looked at next time.
            if let Some(mut s) = try_lock(&s) {
                s.drop_pieces(age);
            }
        }
    }

    /// The connected FileMaker Pro sessions, by connection id.
    pub fn sessions(&self) -> Vec<(u32, Shared)> {
        let mut v: Vec<(u32, Shared)> = self
            .live
            .lock()
            .map(|l| l.iter().map(|(k, s)| (*k, s.clone())).collect())
            .unwrap_or_default();
        v.sort_by_key(|(k, _)| *k);
        v
    }
}

/// A session, used by the TCP connection that carries it and by the extra
/// TCP connections FileMaker Pro opens for it.
pub type Shared = Arc<Mutex<perform::Session>>;

fn shared(s: perform::Session) -> Shared {
    Arc::new(Mutex::new(s))
}

/// The session behind the lock; a poisoned lock (a panic in a handler) is
/// still usable: each command leaves the session consistent.
pub fn lock(s: &Shared) -> std::sync::MutexGuard<'_, perform::Session> {
    s.lock().unwrap_or_else(|e| e.into_inner())
}

/// [`lock`], or `None` while the session is busy: it stays locked for the
/// whole of a script it waits for.
pub fn try_lock(s: &Shared) -> Option<std::sync::MutexGuard<'_, perform::Session>> {
    match s.try_lock() {
        Ok(g) => Some(g),
        Err(std::sync::TryLockError::Poisoned(e)) => Some(e.into_inner()),
        Err(std::sync::TryLockError::WouldBlock) => None,
    }
}

/// Disconnects a session: it ends now (its locks go, Access.log has its
/// close), not when its TCP connection's thread notices.
fn kick(mut g: std::sync::MutexGuard<'_, perform::Session>, host: &hosting::Host) {
    g.kicked = true;
    g.outbox.hang_up();
    g.close(host);
}

/// From the system's secure generator: a connection id is all a request
/// quotes to act for its session.
pub fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    match rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut b)
    {
        Ok(()) => u64::from_le_bytes(b),
        Err(_) => RandomState::new().hash_one(Instant::now()),
    }
}

/// Runs `run` for an accepted connection on a thread of its own, with the
/// limits of both ports: how many are open, and how long a read or a write
/// may wait.
pub(crate) fn on_thread(
    config: &Arc<Config>,
    sock: TcpStream,
    peer: SocketAddr,
    run: impl FnOnce(TcpStream, &Arc<Config>) + Send + 'static,
) {
    struct Open(Arc<Config>);
    impl Drop for Open {
        fn drop(&mut self) {
            self.0.connections.fetch_sub(1, Ordering::Relaxed);
        }
    }
    let before = config.connections.fetch_add(1, Ordering::Relaxed);
    let open = Open(config.clone());
    if before >= config.max_connections {
        eprintln!("{peer} refused: {before} connections open");
        return;
    }
    let wait = Some(config.idle_timeout);
    let started = sock
        .set_read_timeout(wait)
        .and_then(|()| sock.set_write_timeout(Some(config.write_timeout)))
        .and_then(|()| {
            std::thread::Builder::new().spawn(move || {
                let open = open;
                run(sock, &open.0);
            })
        });
    if let Err(e) = started {
        eprintln!("{peer} refused: {e}");
    }
}

/// `text` for the log: escaped, its first 64 characters.
fn loggable(text: &str) -> String {
    text.escape_debug().take(64).collect()
}

/// Accepts connections forever, one thread per connection.
pub fn serve(listener: TcpListener, config: Arc<Config>) -> io::Result<()> {
    let c = config.clone();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(c.idle_timeout.min(Duration::from_secs(10)));
            c.purge_parked();
            c.purge_pieces(c.idle_timeout / 5);
        }
    });
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(s) => s,
            Err(e) => {
                eprintln!("accept: {e}");
                // Out of handles, say: not a busy loop.
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        let peer = stream
            .peer_addr()
            .unwrap_or(SocketAddr::from(([0, 0, 0, 0], 0)));
        if !config.access.admits(peer.ip()) {
            // Closed before any octet is read or sent (docs/admin/security.md).
            eprintln!("{peer} refused: address not allowed");
            continue;
        }
        on_thread(
            &config,
            stream,
            peer,
            move |stream, config| match Link::accept(stream, config.tls.as_ref()) {
                Ok(link) => session(link, peer, config.clone()),
                Err(e) => eprintln!("{peer}: {e}"),
            },
        );
    }
    Ok(())
}

/// Runs one client connection's GIOP session until it ends (port 5003,
/// or the HTTPS tunnel).
pub fn session(link: Link, peer: SocketAddr, config: Arc<Config>) {
    eprintln!(
        "{peer} connected{}",
        match (&link, link.is_tls()) {
            (Link::Ws(_), _) => " (HTTPS tunnel)",
            (_, true) => " (TLS)",
            _ => "",
        }
    );
    static TCP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let tcp = TCP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let session = blank(tcp);
    session.outbox.attach(link.clone(), 0, false);
    let mut c = Connection {
        tcp,
        peer,
        config,
        stream: link.clone(),
        two_way: false,
        active: None,
        connected_at: Instant::now(),
        session: shared(session),
        unknown: 0,
        lent: None,
    };
    // A panic ends this connection only: its session is parked or closed
    // as when the client goes.
    let end = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| c.run(&link)))
        .unwrap_or_else(|_| Err(io::Error::other("internal error")));
    c.end();
    eprintln!(
        "{peer} closed: {}",
        end.map_or_else(|e| e.to_string(), |r| r.into())
    );
    let _ = link.socket().shutdown(std::net::Shutdown::Both);
}

/// The session of TCP connection `tcp` before its `Connect`.
fn blank(tcp: u64) -> perform::Session {
    let mut s = perform::Session::new([0; 16]);
    s.tcp = tcp;
    s
}

struct Connection {
    /// Unique per TCP connection; the session it carries has it too.
    tcp: u64,
    peer: SocketAddr,
    config: Arc<Config>,
    /// Handed to the session's outbox at `Connect` or on a resumption.
    stream: Link,
    /// A request of the client carried `BI_DIR_IIOP` (interfaces.md §1.5).
    two_way: bool,
    /// Connection id of the current `Connect` (NET-02 B-1).
    active: Option<u32>,
    connected_at: Instant,
    session: Shared,
    /// Requests that quoted an unknown connection id.
    unknown: u32,
    /// The session of another TCP connection last used from this one.
    lent: Option<Shared>,
}

type Reply = (u32, Vec<u8>);

/// The service context of a client that takes requests on its connection.
const BI_DIR_IIOP: u32 = 5;

fn exception(name: &str, minor: u32) -> Reply {
    let id = format!("IDL:omg.org/CORBA/{name}:1.0");
    (
        giop::REPLY_SYSTEM_EXCEPTION,
        giop::system_exception_body(&id, minor, giop::COMPLETED_NO),
    )
}

impl Connection {
    /// The TCP connection ended: a connected session is parked for a
    /// resumption, sessions parked too long are closed.
    fn end(&mut self) {
        self.config.purge_parked();
        // The last connection its client had: the locks go now.
        if let Some(s) = self.lent.take() {
            let mut g = lock(&s);
            if g.elsewhere == Some(self.tcp) {
                g.elsewhere = None;
                if g.tcp == 0 {
                    g.park(&self.config.host);
                }
            }
        }
        let s = std::mem::replace(&mut self.session, shared(blank(self.tcp)));
        let mut g = lock(&s);
        // Not a session that another TCP connection has taken over.
        if g.tcp != self.tcp && g.conn.is_some() {
            return;
        }
        match self.active {
            Some(id) if g.conn.is_some() && !g.kicked => {
                g.park(&self.config.host);
                // Listed as parked before it leaves the live ones
                // ([`Connection::check_id`] looks there first).
                if let Ok(mut p) = self.config.parked.lock() {
                    p.insert(id, (Instant::now(), s.clone()));
                }
            }
            _ => g.close(&self.config.host),
        }
        if let (Some(id), Ok(mut l)) = (self.active, self.config.live.lock())
            && l.get(&id).is_some_and(|x| Arc::ptr_eq(x, &s))
        {
            l.remove(&id);
        }
    }

    fn write(&self, b: &[u8]) -> io::Result<()> {
        let outbox = lock(&self.session).outbox.clone();
        outbox.send(&self.stream, b)
    }

    /// The session, if this TCP connection still carries it, was heard.
    fn heard(&self) {
        let mut s = lock(&self.session);
        if s.tcp == self.tcp {
            s.heard = Instant::now();
            s.elsewhere = None;
        }
    }

    /// Ends this connection's session, unless another TCP connection
    /// carries it now.
    fn leave(&self) {
        let mut s = lock(&self.session);
        if s.tcp == self.tcp {
            s.close(&self.config.host);
        }
    }

    /// `s`, now this connection's session, is listed as live under `id`.
    fn list(&self, id: u32, s: &Shared) {
        if let Ok(mut l) = self.config.live.lock() {
            l.insert(id, s.clone());
            if let Ok(mut a) = self.config.addresses.lock() {
                a.insert(id, self.peer.ip().to_canonical());
            }
        }
    }

    /// Unlists `id` if it is this connection's session.
    fn unlist(&self, id: u32) {
        if let Ok(mut l) = self.config.live.lock()
            && l.get(&id).is_some_and(|s| Arc::ptr_eq(s, &self.session))
        {
            l.remove(&id);
        }
    }

    fn run(&mut self, stream: &Link) -> io::Result<&'static str> {
        let mut r = BufReader::new(stream);
        // NET-01 B-17: CloseConnection uses the last request's version, 1.0 if none.
        let mut last_minor = 0;
        loop {
            let msg = match giop::read_message(&mut r, MAX_MESSAGE) {
                Ok(Some(m)) => m,
                Ok(None) => return Ok("by peer"),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    self.write(&giop::encode_close_connection(last_minor))?;
                    return Ok("idle");
                }
                // NET-01 B-5: not GIOP -> close, send nothing.
                Err(e) => return Err(e),
            };
            self.heard();
            let minor = msg.header.minor;
            match msg.header.msg_type {
                MsgType::Request => {
                    last_minor = minor;
                    if let Some(out) = self.request(&msg)? {
                        self.write(&out)?;
                    }
                    if self.unknown >= MAX_UNKNOWN {
                        return Ok("too many unknown connection ids");
                    }
                }
                MsgType::LocateRequest => {
                    last_minor = minor;
                    let (id, key) = giop::parse_locate_request(&msg).map_err(to_io)?;
                    let status = if key == fm::OBJECT_KEY {
                        giop::LOCATE_OBJECT_HERE
                    } else {
                        giop::LOCATE_UNKNOWN_OBJECT
                    };
                    eprintln!(
                        "{} locate id={id} key={} -> {status}",
                        self.peer,
                        key[..key.len().min(64)].escape_ascii()
                    );
                    self.write(&giop::encode_locate_reply(minor, id, status))?;
                }
                // NET-01 B-8: both close with nothing sent.
                MsgType::CloseConnection => return Ok("CloseConnection"),
                MsgType::MessageError => return Ok("MessageError"),
                // Answers to our `Notify` calls (notifications.md §2): nothing to do.
                MsgType::Reply | MsgType::LocateReply => {
                    eprintln!(
                        "{} answer to a Notify: {} octets",
                        self.peer,
                        msg.data.len()
                    )
                }
                // Not tested on FileMaker Server (B-8 🔸); a client has no reason to
                // send them, and a cancel can be ignored since replies are immediate.
                t => eprintln!("{} ignored {t:?}", self.peer),
            }
        }
    }

    /// Handles a Request; returns the Reply to send, if any.
    fn request(&mut self, msg: &Message) -> io::Result<Option<Vec<u8>>> {
        let (h, mut body) = giop::parse_request(msg).map_err(to_io)?;
        eprintln!(
            "{} request id={} op={} key={}{} args={}B",
            self.peer,
            h.request_id,
            loggable(&h.operation),
            h.object_key[..h.object_key.len().min(64)].escape_ascii(),
            if h.response_expected { "" } else { " oneway" },
            body.remaining()
        );
        let start = std::time::Instant::now();
        // Before `Connect` names the session, the connection's address.
        let peer = self.peer.to_string();
        let who = |s: &perform::Session| {
            let at = if s.peer.is_empty() { &peer } else { &s.peer };
            logs::client(&s.user, &s.machine, at)
        };
        let begun_as = who(&lock(&self.session));
        self.config.meter.begin(&begun_as);
        let (status, out) = if h.object_key != fm::OBJECT_KEY {
            // NET-01 B-11, whatever the operation.
            exception("OBJECT_NOT_EXIST", 0x4F4D_0001)
        } else {
            // The arguments are not printed: they may hold credentials, or
            // what identifies the client's computer.
            let n = body.remaining();
            self.dispatch(&h, &mut body).unwrap_or_else(|e| {
                eprintln!(
                    "{} {}: bad arguments ({n} octets): {e}",
                    self.peer,
                    loggable(&h.operation)
                );
                exception("MARSHAL", 0)
            })
        };
        if status != giop::REPLY_NO_EXCEPTION {
            eprintln!("{} -> system exception for id={}", self.peer, h.request_id);
        }
        let took = start.elapsed();
        if took.as_millis() >= 500 {
            eprintln!("{} slow reply id={}: {took:?}", self.peer, h.request_id);
        }
        let reply = h.response_expected.then(|| {
            let r = giop::encode_reply(msg.header.minor, h.request_id, status, &out);
            match self.config.giop_fragment {
                0 => r,
                n => giop::fragment(&r, n),
            }
        });
        let (client, target) = {
            let s = lock(&self.session);
            let names: Vec<String> = s
                .files()
                .iter()
                .filter_map(|(id, _)| self.config.host.by_id(*id).map(|f| f.name.clone()))
                .collect();
            (who(&s), names.join(", "))
        };
        self.config.meter.end(
            &begun_as,
            logs::Call {
                start: start.saturating_duration_since(self.config.meter.started),
                elapsed: took,
                operation: h.operation.to_string(),
                target,
                // The GIOP header is 12 octets.
                bytes_in: msg.data.len() as u64 + 12,
                bytes_out: reply.as_ref().map_or(0, |r| r.len() as u64),
                client,
                ..logs::Call::default()
            },
        );
        Ok(reply)
    }

    fn dispatch(&mut self, h: &RequestHeader, d: &mut Decoder) -> basecraft_wire::Result<Reply> {
        let ok = |b: Vec<u8>| Ok((giop::REPLY_NO_EXCEPTION, b));
        self.two_way |= h.service_contexts.iter().any(|c| c.id == BI_DIR_IIOP);
        match h.operation.as_str() {
            // NET-01 B-19.
            "_is_a" => {
                let id = d.string()?;
                ok(vec![u8::from(
                    id == fm::REPO_ID || id == "IDL:omg.org/CORBA/Object:1.0",
                )])
            }
            // NET-02 B-2 to B-4.
            "Connect" => {
                let a = fm::parse_connect(d)?;
                let cb = a.callback.iiop.first();
                eprintln!(
                    "{} Connect from {:?} ({}), callback {}:{} (+{} alternates), unknown {:?}",
                    self.peer,
                    a.ident.machine_name,
                    a.ident.product,
                    cb.map_or("?".into(), |p| loggable(&p.host)),
                    cb.map_or(0, |p| p.port),
                    cb.map_or(0, |p| p.alternate_addresses().len()),
                    a.unknown
                );
                let id = random_u64() as u32;
                if let Some(old) = self.active.replace(id) {
                    self.unlist(old);
                }
                self.connected_at = Instant::now();
                let r = random_u64().to_le_bytes();
                let r2 = random_u64().to_le_bytes();
                let mut header = [0u8; 18];
                header[..8].copy_from_slice(&r);
                header[8..16].copy_from_slice(&r2);
                header[16..].copy_from_slice(&[0x22, 0x03]);
                // The first 16 octets are the connection salt (authentication.md §1).
                let mut salt = [0; 16];
                salt.copy_from_slice(&header[..16]);
                self.leave();
                let mut s = perform::Session::new(salt);
                s.tcp = self.tcp;
                s.conn = Some(id);
                s.peer = self.peer.to_string();
                s.machine = a.ident.machine_name.clone();
                s.product = a.ident.product.clone();
                logs::access(
                    638,
                    &format!(
                        "Client \"{}\" opening a connection from \"{}\" using \"{}\".",
                        s.machine,
                        self.peer.ip(),
                        s.product
                    ),
                );
                s.outbox.attach(self.stream.clone(), id, self.two_way);
                self.session = shared(s);
                self.list(id, &self.session);
                let block = fm::server_block(
                    &header,
                    &self.config.server_name,
                    &self.config.server_id,
                    self.config.https_port,
                );
                eprintln!("{} -> connection id {id:08x}", self.peer);
                ok(fm::connect_reply(id, &block))
            }
            // NET-02 B-6.
            // notifications.md §5: re-attach a parked session.
            "Reconnect" => {
                let id = d.ulong()?;
                read_ior(d)?;
                let _ = self.check_id(id);
                ok(vec![u8::from(self.active == Some(id))])
            }
            "Disconnect" => {
                let id = d.ulong()?;
                if self.check_id(id).is_none() {
                    return Ok(exception("BAD_PARAM", 0));
                }
                self.unlist(id);
                if self.active == Some(id) {
                    self.active = None;
                }
                ok(Vec::new())
            }
            // NET-02 B-7, B-8.
            "Tickle" => {
                let c = fm::parse_command(d)?;
                let Some(session) = self.check_id(c.conn_id) else {
                    return Ok(exception("BAD_PARAM", 0));
                };
                eprintln!(
                    "{} Tickle, {} s since Connect",
                    self.peer,
                    self.connected_at.elapsed().as_secs()
                );
                if self.idle_out(c.conn_id) {
                    return Ok(exception("BAD_PARAM", 0));
                }
                let session = lock(&session);
                let back = session.outbox.unsent();
                ok(fm::tickle_reply(session.first_block(&back)))
            }
            "Perform" => {
                let a = fm::parse_perform(d)?;
                let Some(session) = self.check_id(a.conn_id) else {
                    return Ok(exception("BAD_PARAM", 0));
                };
                // interfaces.md §1.4.
                let ok_size = |n: usize| (20..=0x20_0000).contains(&n);
                if !ok_size(a.reply_capacity as usize) || !ok_size(a.command.len()) {
                    return Ok(exception("BAD_PARAM", 0));
                }
                // The payload may hold credentials: only the opcode and size are logged.
                eprintln!(
                    "{} Perform {:#04x} file={} stack={}B",
                    self.peer,
                    a.command[0],
                    stack::header(a.command).map_or(0, |h| h.file),
                    a.command.len() - stack::HEADER_LEN
                );
                let peer = self.peer.to_string();
                let mut session = lock(&session);
                session.cap = a.reply_capacity as usize;
                let reply = perform::perform(
                    &self.config.host,
                    &mut session,
                    &self.config.server_name,
                    &peer,
                    a.command,
                );
                if reply.len() > a.reply_capacity as usize {
                    eprintln!(
                        "{} warning: reply of {} octets over capacity",
                        self.peer,
                        reply.len()
                    );
                }
                if session.tcp == self.tcp {
                    session.heard = Instant::now();
                }
                let mut back = session.outbox.unsent();
                back.append(&mut session.back);
                ok(fm::perform_reply(&reply, session.first_block(&back)))
            }
            _ => Ok(exception("BAD_OPERATION", 0)),
        }
    }

    /// SEC-01 session timeout, checked at each `Tickle` (about once a
    /// minute): an idle session that may be disconnected is closed.
    // ponytail: checked only when the client tickles; a timer per session
    // if a finer grain matters.
    fn idle_out(&mut self, id: u32) -> bool {
        let Some(limit) = self.config.client_idle else {
            return false;
        };
        let out = {
            let s = lock(&self.session);
            s.tcp == self.tcp && s.last.elapsed() >= limit && s.idle_disconnect()
        };
        if out && self.active == Some(id) {
            eprintln!("{} idle for {limit:?}: disconnected", self.peer);
            let outbox = lock(&self.session).outbox.clone();
            outbox.hang_up();
            self.unlist(id);
            self.active = None;
            lock(&self.session).close(&self.config.host);
        }
        out
    }

    /// The session a request quoting connection id `id` acts on. A parked
    /// session resumes on this TCP connection (notifications.md §5). A
    /// session live on another TCP connection is used from here as well:
    /// FileMaker Pro opens an extra TCP connection to send a request while
    /// one is in progress, quoting the same connection id (find.md §8). But
    /// when that other one has been silent for longer than a client's
    /// keep-alive interval, the client has left it without the host being
    /// told: the session moves here. An id this host never issued, or one
    /// that ended, is refused (`None`): FileMaker Server answers it with
    /// `BAD_PARAM` and the client makes a fresh `Connect` (interfaces.md
    /// §1.3). So is one quoted from another address than its session's.
    fn check_id(&mut self, id: u32) -> Option<Shared> {
        if self.active == Some(id) && lock(&self.session).tcp == self.tcp {
            return Some(self.session.clone());
        }
        if !self.config.issued_to(id, self.peer.ip()) {
            eprintln!(
                "{} warning: connection id {id:08x} is unknown from this address: refused",
                self.peer
            );
            self.unknown += 1;
            return None;
        }
        self.config.purge_parked();
        let live = self.config.live.lock().ok()?.get(&id).cloned();
        let found = live.or_else(|| {
            let p = self.config.parked.lock().ok()?;
            p.get(&id).map(|(_, s)| s.clone())
        });
        // An ended session has no connection id any more.
        let g = found.as_ref().map(lock).filter(|g| g.conn == Some(id));
        let (Some(s), Some(mut g)) = (&found, g) else {
            eprintln!(
                "{} warning: connection id {id:08x} is unknown: refused",
                self.peer
            );
            self.unknown += 1;
            return None;
        };
        // Half the idle time-out: 75 s, for a keep-alive every 60 s.
        if g.tcp != 0 && g.heard.elapsed() < self.config.idle_timeout / 2 {
            g.elsewhere = Some(self.tcp);
            drop(g);
            self.lent.clone_from(&found);
            return found;
        }
        eprintln!("{} resumes connection id {id:08x}", self.peer);
        g.tcp = self.tcp;
        g.heard = Instant::now();
        g.elsewhere = None;
        g.outbox.attach(self.stream.clone(), id, self.two_way);
        self.list(id, s);
        if let Ok(mut p) = self.config.parked.lock() {
            p.remove(&id);
        }
        drop(g);
        if !Arc::ptr_eq(s, &self.session) {
            self.leave();
            if let Some(old) = self.active {
                self.unlist(old);
            }
        }
        self.active = Some(id);
        self.session = s.clone();
        found
    }
}

fn to_io(e: basecraft_wire::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}
