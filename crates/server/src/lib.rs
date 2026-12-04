//! basecraft-server: hosts FileMaker files for FileMaker Pro clients over GIOP
//! on port 5003 (NET-01, NET-02, docs/protocol).

pub mod auth;
pub mod calc;
pub mod containers;
pub mod find;
pub mod fm;
pub mod hosting;
pub mod notify;
pub mod perform;
pub mod stack;
pub mod store;
pub mod tls;

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::io::{self, BufReader};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use basecraft_wire::Decoder;
use basecraft_wire::giop::{self, Message, MsgType, RequestHeader};
use basecraft_wire::ior::read_ior;

use tls::Link;

/// Largest message body accepted. NET-01 U2: FileMaker Server's own limit is
/// unknown; this one only stops a peer from making us buffer without bound.
pub const MAX_MESSAGE: usize = 64 << 20;

pub struct Config {
    /// Close a connection idle this long (NET-01 B-17: at least 140 s).
    pub idle_timeout: Duration,
    /// Server name sent in the `Connect` reply (NET-02 B-4).
    pub server_name: String,
    /// 32 upper-case hex digits (NET-02 B-4).
    pub server_id: String,
    pub host: Arc<hosting::Host>,
    /// Sessions whose TCP connection was lost, by connection id, kept for
    /// `idle_timeout`: FileMaker Pro resumes them on a new TCP connection
    /// (notifications.md §5).
    pub parked: Mutex<HashMap<u32, (Instant, perform::Session)>>,
    /// Connection ids handed out by `Connect` and not yet ended. A request
    /// quoting any other id is refused (interfaces.md §1.4).
    pub issued: Mutex<HashSet<u32>>,
    /// Set: clients that open with a TLS handshake get TLS, the others are
    /// served in clear (NET-14, tls.md).
    pub tls: Option<Arc<rustls::ServerConfig>>,
}

impl Config {
    fn forget(&self, id: u32) {
        if let Ok(mut i) = self.issued.lock() {
            i.remove(&id);
        }
    }

    pub fn new(server_name: String, host: Arc<hosting::Host>) -> Self {
        // ponytail: a new id per run; persist it once the server has a data folder.
        let server_id = format!("{:016X}{:016X}", random_u64(), random_u64());
        Self {
            idle_timeout: Duration::from_secs(150),
            server_name,
            server_id,
            host,
            parked: Mutex::default(),
            issued: Mutex::default(),
            tls: None,
        }
    }
}

/// Not cryptographic. NET-02 B-3 leaves open whether connection ids must be
/// unpredictable.
// ponytail: the connection salt comes from here too; it only keys the
// credential obfuscation, real confidentiality needs TLS (authentication.md §1).
pub fn random_u64() -> u64 {
    RandomState::new().hash_one(Instant::now())
}

/// Accepts connections forever, one thread per connection.
pub fn serve(listener: TcpListener, config: Arc<Config>) -> io::Result<()> {
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(s) => s,
            Err(e) => {
                eprintln!("accept: {e}");
                continue;
            }
        };
        let config = config.clone();
        std::thread::spawn(move || {
            let peer = stream
                .peer_addr()
                .unwrap_or(SocketAddr::from(([0, 0, 0, 0], 0)));
            let link = stream
                .set_read_timeout(Some(config.idle_timeout))
                .and_then(|()| Link::accept(stream, config.tls.as_ref()));
            let link = match link {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("{peer}: {e}");
                    return;
                }
            };
            eprintln!(
                "{peer} connected{}",
                if link.is_tls() { " (TLS)" } else { "" }
            );
            let session = perform::Session::new([0; 16]);
            session.outbox.attach(link.clone(), 0);
            let mut c = Connection {
                peer,
                config,
                stream: link.clone(),
                active: None,
                connected_at: Instant::now(),
                session,
            };
            let end = c.run(&link);
            c.end();
            eprintln!(
                "{peer} closed: {}",
                end.map_or_else(|e| e.to_string(), |r| r.into())
            );
            let _ = link.socket().shutdown(std::net::Shutdown::Both);
        });
    }
    Ok(())
}

struct Connection {
    peer: SocketAddr,
    config: Arc<Config>,
    /// Handed to the session's outbox at `Connect` or on a resumption.
    stream: Link,
    /// Connection id of the current `Connect` (NET-02 B-1).
    active: Option<u32>,
    connected_at: Instant,
    session: perform::Session,
}

type Reply = (u32, Vec<u8>);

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
        let host = &self.config.host;
        let Ok(mut parked) = self.config.parked.lock() else {
            return;
        };
        let timeout = self.config.idle_timeout;
        parked.retain(|id, (since, s)| {
            let keep = since.elapsed() < timeout;
            if !keep {
                s.close(host);
                self.config.forget(*id);
            }
            keep
        });
        let mut s = std::mem::replace(&mut self.session, perform::Session::new([0; 16]));
        match self.active {
            Some(id) => {
                s.park(host);
                parked.insert(id, (Instant::now(), s));
            }
            None => s.close(host),
        }
    }

    fn write(&self, b: &[u8]) -> io::Result<()> {
        self.session.outbox.send(b)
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
            let minor = msg.header.minor;
            match msg.header.msg_type {
                MsgType::Request => {
                    last_minor = minor;
                    if let Some(out) = self.request(&msg)? {
                        self.write(&out)?;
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
                        key.escape_ascii()
                    );
                    self.write(&giop::encode_locate_reply(minor, id, status))?;
                }
                // NET-01 B-8: both close with nothing sent.
                MsgType::CloseConnection => return Ok("CloseConnection"),
                MsgType::MessageError => return Ok("MessageError"),
                // Answers to our `Notify` calls (notifications.md §2): nothing to do.
                MsgType::Reply | MsgType::LocateReply => {}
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
            h.operation,
            h.object_key.escape_ascii(),
            if h.response_expected { "" } else { " oneway" },
            body.remaining()
        );
        let start = std::time::Instant::now();
        let (status, out) = if h.object_key != fm::OBJECT_KEY {
            // NET-01 B-11, whatever the operation.
            exception("OBJECT_NOT_EXIST", 0x4F4D_0001)
        } else {
            let args = body.clone().rest();
            self.dispatch(&h, &mut body).unwrap_or_else(|e| {
                eprintln!("{} {}: bad arguments: {e}", self.peer, h.operation);
                // Perform arguments may hold credentials.
                if h.operation != "Perform" {
                    eprintln!("  args {args:02x?}");
                }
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
        Ok(h.response_expected
            .then(|| giop::encode_reply(msg.header.minor, h.request_id, status, &out)))
    }

    fn dispatch(&mut self, h: &RequestHeader, d: &mut Decoder) -> basecraft_wire::Result<Reply> {
        let ok = |b: Vec<u8>| Ok((giop::REPLY_NO_EXCEPTION, b));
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
                    cb.map_or("?", |p| p.host.as_str()),
                    cb.map_or(0, |p| p.port),
                    cb.map_or(0, |p| p.alternate_addresses().len()),
                    a.unknown
                );
                let id = random_u64() as u32;
                if let Ok(mut i) = self.config.issued.lock() {
                    i.insert(id);
                }
                self.active = Some(id);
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
                self.session.close(&self.config.host);
                self.session = perform::Session::new(salt);
                self.session.outbox.attach(self.stream.clone(), id);
                let block =
                    fm::server_block(&header, &self.config.server_name, &self.config.server_id);
                eprintln!("{} -> connection id {id:08x}", self.peer);
                ok(fm::connect_reply(id, &block))
            }
            // NET-02 B-6.
            // notifications.md §5: re-attach a parked session.
            "Reconnect" => {
                let id = d.ulong()?;
                read_ior(d)?;
                self.check_id(id);
                ok(vec![u8::from(self.active == Some(id))])
            }
            "Disconnect" => {
                let id = d.ulong()?;
                if !self.check_id(id) {
                    return Ok(exception("BAD_PARAM", 0));
                }
                self.config.forget(id);
                self.active = None;
                ok(Vec::new())
            }
            // NET-02 B-7, B-8.
            "Tickle" => {
                let c = fm::parse_command(d)?;
                if !self.check_id(c.conn_id) {
                    return Ok(exception("BAD_PARAM", 0));
                }
                eprintln!(
                    "{} Tickle, {} s since Connect",
                    self.peer,
                    self.connected_at.elapsed().as_secs()
                );
                ok(fm::tickle_reply())
            }
            "Perform" => {
                let a = fm::parse_perform(d)?;
                if !self.check_id(a.conn_id) {
                    return Ok(exception("BAD_PARAM", 0));
                }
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
                self.session.cap = a.reply_capacity as usize;
                let reply = perform::perform(
                    &self.config.host,
                    &mut self.session,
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
                let back = std::mem::take(&mut self.session.back);
                ok(fm::perform_reply(&reply, &back))
            }
            _ => Ok(exception("BAD_OPERATION", 0)),
        }
    }

    /// A request quoting a parked connection id resumes that session on this
    /// TCP connection (notifications.md §5). An id this host never issued, or
    /// one that ended, is refused (false): FileMaker Server answers it with
    /// `BAD_PARAM` and the client makes a fresh `Connect` (interfaces.md
    /// §1.3). An id live on another TCP connection is served and logged.
    fn check_id(&mut self, id: u32) -> bool {
        if self.active == Some(id) {
            return true;
        }
        let parked = self
            .config
            .parked
            .lock()
            .ok()
            .and_then(|mut p| p.remove(&id));
        match parked {
            Some((since, mut s)) if since.elapsed() >= self.config.idle_timeout => {
                s.close(&self.config.host);
                self.config.forget(id);
            }
            Some((_, s)) => {
                eprintln!("{} resumes connection id {id:08x}", self.peer);
                self.session.close(&self.config.host);
                self.session = s;
                self.session.outbox.attach(self.stream.clone(), id);
                self.active = Some(id);
                return true;
            }
            None => {}
        }
        let live = self.config.issued.lock().is_ok_and(|i| i.contains(&id));
        eprintln!(
            "{} warning: connection id {id:08x} is {}",
            self.peer,
            if live {
                "not the active one"
            } else {
                "unknown: refused"
            }
        );
        live
    }
}

fn to_io(e: basecraft_wire::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}
