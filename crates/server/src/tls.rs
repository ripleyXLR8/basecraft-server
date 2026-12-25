//! TLS on port 5003 (NET-14, docs/protocol/tls.md).
//!
//! FileMaker Pro opens each connection with a TLS ClientHello; a host with
//! TLS answers it on the same port, a host without TLS closes the connection
//! and the client retries in clear. So one listener serves both: the first
//! octet tells them apart.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};

/// First octet of a TLS handshake record.
pub const HANDSHAKE: u8 = 0x16;

fn config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> io::Result<ServerConfig> {
    ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .and_then(|b| b.with_no_client_auth().with_single_cert(certs, key))
        .map_err(io::Error::other)
}

/// A certificate chain and its private key, both PEM.
pub fn from_pem(cert: &Path, key: &Path) -> io::Result<ServerConfig> {
    let certs = CertificateDer::pem_file_iter(cert)
        .and_then(|i| i.collect::<Result<Vec<_>, _>>())
        .map_err(|e| io::Error::other(format!("{}: {e}", cert.display())))?;
    let key = PrivateKeyDer::from_pem_file(key)
        .map_err(|e| io::Error::other(format!("{}: {e}", key.display())))?;
    config(certs, key)
}

/// A new self-signed certificate for `names` (host names or IP addresses);
/// the first one is also its common name, which FileMaker Pro shows.
/// Returns the configuration and the certificate as PEM.
pub fn self_signed(names: Vec<String>) -> io::Result<(ServerConfig, String)> {
    let cn = names.first().cloned().unwrap_or_default();
    let mut params = rcgen::CertificateParams::new(names).map_err(io::Error::other)?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    let key = rcgen::KeyPair::generate().map_err(io::Error::other)?;
    let cert = params.self_signed(&key).map_err(io::Error::other)?;
    let der = PrivatePkcs8KeyDer::from(key.serialize_der());
    Ok((config(vec![cert.der().clone()], der.into())?, cert.pem()))
}

/// A TLS connection shared by the connection's reader thread and the
/// threads that write to it (replies and `Notify`, notify.rs).
///
/// The reader waits on the socket without holding the lock, so writers are
/// never blocked behind a read.
pub struct Tls {
    sock: TcpStream,
    state: Mutex<State>,
}

struct State {
    conn: ServerConnection,
    /// Decrypted octets not yet read.
    plain: Vec<u8>,
}

impl Tls {
    pub fn new(sock: TcpStream, config: Arc<ServerConfig>) -> io::Result<Self> {
        let mut conn = ServerConnection::new(config).map_err(io::Error::other)?;
        conn.set_buffer_limit(None);
        Ok(Tls {
            sock,
            state: Mutex::new(State {
                conn,
                plain: Vec::new(),
            }),
        })
    }

    pub fn socket(&self) -> &TcpStream {
        &self.sock
    }

    fn lock(&self) -> io::Result<std::sync::MutexGuard<'_, State>> {
        self.state.lock().map_err(|_| io::Error::other("poisoned"))
    }

    fn flush_tls(&self, c: &mut ServerConnection) -> io::Result<()> {
        while c.wants_write() {
            c.write_tls(&mut &self.sock)?;
        }
        Ok(())
    }
}

impl Read for &Tls {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut raw = [0u8; 16 * 1024];
        loop {
            {
                let mut s = self.lock()?;
                if !s.plain.is_empty() {
                    let n = buf.len().min(s.plain.len());
                    buf[..n].copy_from_slice(&s.plain[..n]);
                    s.plain.drain(..n);
                    return Ok(n);
                }
            }
            // Idle and read timeouts come from the socket, as in clear.
            let n = (&self.sock).read(&mut raw)?;
            if n == 0 {
                return Ok(0);
            }
            let mut s = self.lock()?;
            let State { conn, plain } = &mut *s;
            let mut rd = &raw[..n];
            while !rd.is_empty() {
                conn.read_tls(&mut rd)?;
                let processed = conn.process_new_packets();
                // Sends the alert, or the next handshake flight.
                let sent = self.flush_tls(conn);
                let st = processed.map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                sent?;
                let mut take = vec![0; st.plaintext_bytes_to_read()];
                conn.reader().read_exact(&mut take)?;
                plain.extend(take);
                if st.peer_has_closed() && plain.is_empty() {
                    return Ok(0);
                }
            }
        }
    }
}

impl Write for &Tls {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let mut s = self.lock()?;
        let n = s.conn.writer().write(b)?;
        self.flush_tls(&mut s.conn)?;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The byte stream of one client connection, in clear or in TLS. Clones
/// share the connection.
#[derive(Clone)]
pub enum Link {
    Plain(Arc<TcpStream>),
    Tls(Arc<Tls>),
    /// The HTTPS tunnel (NET-15): WebSocket frames over the HTTPS port.
    Ws(Arc<crate::tunnel::Ws>),
}

impl Link {
    pub fn socket(&self) -> &TcpStream {
        match self {
            Link::Plain(s) => s,
            Link::Tls(t) => t.socket(),
            Link::Ws(w) => w.inner.socket(),
        }
    }

    pub fn is_tls(&self) -> bool {
        match self {
            Link::Ws(w) => w.inner.is_tls(),
            l => matches!(l, Link::Tls(_)),
        }
    }

    /// Wraps an accepted socket: TLS when `tls` is set and the client's
    /// first octet starts a TLS handshake, in clear otherwise.
    pub fn accept(sock: TcpStream, tls: Option<&Arc<ServerConfig>>) -> io::Result<Link> {
        if let Some(cfg) = tls {
            // A silent client stays in clear, so the idle timeout applies.
            let mut first = [0u8; 1];
            if matches!(sock.peek(&mut first), Ok(1)) && first[0] == HANDSHAKE {
                return Ok(Link::Tls(Arc::new(Tls::new(sock, cfg.clone())?)));
            }
        }
        Ok(Link::Plain(Arc::new(sock)))
    }
}

impl Read for &Link {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Link::Plain(s) => (&**s).read(buf),
            Link::Tls(t) => (&**t).read(buf),
            Link::Ws(w) => (&**w).read(buf),
        }
    }
}

/// Most octets handed to the socket at once: the write time-out then
/// measures a client that takes nothing, not a slow link.
const PART: usize = 64 << 10;

impl Write for &Link {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let part = &b[..b.len().min(PART)];
        match self {
            Link::Plain(s) => (&**s).write(part),
            Link::Tls(t) => (&**t).write(part),
            Link::Ws(w) => (&**w).write(b),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
