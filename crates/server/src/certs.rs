//! Server certificates (SEC-02, docs/admin/security.md §3): the
//! certificate port 5003 and the HTTPS port present, kept in a
//! certificate folder (`--certs DIR`), replaced while the server runs.
//!
//! - `server.pem`: the certificate, then its intermediates; `server.key`:
//!   its private key, encrypted (PKCS #8 "ENCRYPTED PRIVATE KEY",
//!   PBES2 with PBKDF2-HMAC-SHA256 and AES-256-CBC) with the server's
//!   secret.
//! - `request.csr`, `request.key`: the last certificate signing request
//!   and its key (encrypted likewise); a certificate imported without a
//!   key uses that one.
//! - The secret: `server.secret` in the folder unless `--certs-secret
//!   FILE` puts it elsewhere; 32 random octets in hexadecimal, made at
//!   the first import or request, owner-only on Unix. Like the key file
//!   of encrypted databases (SEC-04), it is best kept outside the folder.
//!   An unencrypted `server.key` written by hand is still read.
//!
//! Without a certificate in the folder the server presents a self-signed
//! one, as FileMaker Server presents its default certificate. Importing a
//! certificate (Admin API or `basecraft-server certificate import`)
//! replaces the files; the server notices a new `server.pem` within a
//! minute, so a renewal needs no restart.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::SystemTime;

use pkcs8::der::EncodePem;
use pkcs8::der::asn1::OctetString;
use pkcs8::{
    EncryptedPrivateKeyInfoOwned, EncryptedPrivateKeyInfoRef, LineEnding, SecretDocument,
    pkcs5::pbes2,
};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

pub const CERT: &str = "server.pem";
pub const KEY: &str = "server.key";
pub const REQUEST: &str = "request.csr";
pub const REQUEST_KEY: &str = "request.key";
pub const SECRET: &str = "server.secret";
/// PBKDF2 rounds for keys sealed with the secret: the secret is 256
/// random bits, so the rounds add little.
const ROUNDS: u32 = 10_000;
const ENCRYPTED: &str = "ENCRYPTED PRIVATE KEY";

/// The certificate presented now, and where it is kept.
pub struct Certs {
    dir: Option<PathBuf>,
    /// The secret the folder's keys are encrypted with.
    secret: Option<PathBuf>,
    /// Names of the self-signed certificate.
    names: Vec<String>,
    current: RwLock<Arc<CertifiedKey>>,
    /// `server.pem`'s modification time when last read (`None`: absent).
    seen: Mutex<Option<SystemTime>>,
}

impl fmt::Debug for Certs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Certs")
    }
}

impl ResolvesServerCert for Certs {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current.read().ok().map(|c| c.clone())
    }
}

/// What the Admin API shows of a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    pub subject: String,
    pub issuer: String,
    /// `YYYY-MM-DD HH:MM:SS`, UTC.
    pub not_after: String,
    pub expired: bool,
}

fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn certified(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<CertifiedKey, String> {
    if chain.is_empty() {
        return Err("no certificate".into());
    }
    CertifiedKey::from_der(chain, key, &provider())
        .map_err(|e| format!("the private key does not fit the certificate: {e}"))
}

fn self_signed(names: &[String]) -> io::Result<CertifiedKey> {
    let cn = names.first().cloned().unwrap_or_default();
    let mut params = rcgen::CertificateParams::new(names.to_vec()).map_err(io::Error::other)?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    let key = rcgen::KeyPair::generate().map_err(io::Error::other)?;
    let cert = params.self_signed(&key).map_err(io::Error::other)?;
    let der = PrivateKeyDer::Pkcs8(key.serialize_der().into());
    certified(vec![cert.der().clone()], der).map_err(io::Error::other)
}

/// The certificates of a PEM text, in order.
fn pem_chain(pem: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("certificate: {e}"))
}

/// A private key, PEM; an encrypted one (PKCS #8) with `password`.
/// The password never goes into an error.
pub fn pem_key(pem: &str, password: Option<&str>) -> Result<PrivateKeyDer<'static>, String> {
    let (begin, end) = (
        format!("-----BEGIN {ENCRYPTED}-----"),
        format!("-----END {ENCRYPTED}-----"),
    );
    let (Some(b), Some(e)) = (pem.find(&begin), pem.find(&end)) else {
        return PrivateKeyDer::from_pem_slice(pem.as_bytes())
            .map_err(|e| format!("private key: {e}"));
    };
    let pw = password
        .filter(|p| !p.is_empty())
        .ok_or("the private key is encrypted: give its password")?;
    let block = pem.get(b..e + end.len()).ok_or("private key: bad PEM")?;
    let (_, doc) = SecretDocument::from_pem(block).map_err(|e| format!("private key: {e}"))?;
    let der = EncryptedPrivateKeyInfoRef::try_from(doc.as_bytes())
        .map_err(|e| format!("private key: {e}"))?
        .decrypt(pw)
        .map_err(|_| "the private key could not be decrypted: wrong password")?;
    PrivateKeyDer::try_from(der.as_bytes())
        .map(|k| k.clone_key())
        .map_err(|e| format!("private key: {e}"))
}

/// `key` encrypted with `password` as PKCS #8 PEM (PBES2,
/// PBKDF2-HMAC-SHA256, AES-256-CBC). The plaintext is the key's DER as
/// given (PKCS #8, SEC 1 or PKCS #1), which [`pem_key`] reads back.
pub fn seal(key: &PrivateKeyDer<'_>, password: &str) -> Result<String, String> {
    let (mut salt, mut iv) = ([0u8; 16], [0u8; 16]);
    let rng = provider().secure_random;
    rng.fill(&mut salt)
        .and_then(|()| rng.fill(&mut iv))
        .map_err(|_| "no random numbers")?;
    let params = pbes2::Parameters::generate_pbkdf2_sha256_aes256cbc(ROUNDS, &salt, iv)
        .map_err(|e| e.to_string())?;
    let data = params
        .encrypt(password, key.secret_der())
        .map_err(|e| e.to_string())?;
    EncryptedPrivateKeyInfoOwned {
        encryption_algorithm: params.into(),
        encrypted_data: OctetString::new(data).map_err(|e| e.to_string())?,
    }
    .to_pem(LineEnding::LF)
    .map_err(|e| e.to_string())
}

/// The secret in `path`; with `create`, a new one when there is none.
fn secret(path: &Path, create: bool) -> Result<Option<String>, String> {
    match std::fs::read_to_string(path) {
        Ok(t) => Ok(Some(t.trim().to_string())),
        Err(e) if e.kind() == io::ErrorKind::NotFound && create => {
            let mut r = [0u8; 32];
            provider()
                .secure_random
                .fill(&mut r)
                .map_err(|_| "no random numbers")?;
            let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
            if let Some(d) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
            }
            write_private(path, &hex).map_err(|e| format!("{}: {e}", path.display()))?;
            Ok(Some(hex))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Writes `text` to `path` through a temporary file, so that it is never
/// half written; readable by its owner only on Unix, from the start.
pub(crate) fn write_private(path: &Path, text: &str) -> io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    // One left by an interrupted write would keep its own permissions.
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
    open.open(&tmp)?.write_all(text.as_bytes())?;
    std::fs::rename(&tmp, path)
}

impl Certs {
    /// The certificate of `dir` if it holds one, else a new self-signed
    /// one for `names`. `secret`: where the secret is, if not in `dir`.
    pub fn open(
        dir: Option<PathBuf>,
        secret: Option<PathBuf>,
        names: Vec<String>,
    ) -> io::Result<Arc<Certs>> {
        let c = Certs {
            current: RwLock::new(Arc::new(self_signed(&names)?)),
            secret: secret.or_else(|| dir.as_ref().map(|d| d.join(SECRET))),
            dir,
            names,
            seen: Mutex::default(),
        };
        c.reload()?;
        Ok(Arc::new(c))
    }

    /// A certificate chain and key given as files (`--tls-cert`,
    /// `--tls-key`), without a folder.
    pub fn from_files(cert: &Path, key: &Path) -> io::Result<Arc<Certs>> {
        let read = |p: &Path| {
            std::fs::read_to_string(p)
                .map_err(|e| io::Error::other(format!("{}: {e}", p.display())))
        };
        let ck = certified(pem_chain(&read(cert)?).map_err(io::Error::other)?, {
            pem_key(&read(key)?, None).map_err(io::Error::other)?
        })
        .map_err(io::Error::other)?;
        Ok(Arc::new(Certs {
            dir: None,
            secret: None,
            names: Vec::new(),
            current: RwLock::new(Arc::new(ck)),
            seen: Mutex::default(),
        }))
    }

    pub fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    /// The secret; with `create`, made when missing.
    fn secret(&self, create: bool) -> Result<Option<String>, String> {
        match &self.secret {
            Some(p) => secret(p, create),
            None => Ok(None),
        }
    }

    /// A signing request in the folder ([`request`]), its key encrypted
    /// with the secret.
    pub fn request(&self, subject: &str, curve: Option<&str>) -> Result<String, String> {
        let dir = self.dir.as_ref().ok_or("no certificate folder")?;
        request(dir, self.secret.as_deref(), subject, curve)
    }

    fn set(&self, ck: CertifiedKey) {
        if let Ok(mut c) = self.current.write() {
            *c = Arc::new(ck);
        }
    }

    /// Reads `server.pem` and `server.key` of the folder again if
    /// `server.pem` changed; a self-signed certificate when they are gone.
    pub fn reload(&self) -> io::Result<()> {
        let Some(dir) = &self.dir else { return Ok(()) };
        let cert = dir.join(CERT);
        let stamp = std::fs::metadata(&cert).and_then(|m| m.modified()).ok();
        let Ok(mut seen) = self.seen.lock() else {
            return Ok(());
        };
        if *seen == stamp {
            return Ok(());
        }
        *seen = stamp;
        if stamp.is_none() {
            // Removed: self-signed again.
            self.set(self_signed(&self.names)?);
            return Ok(());
        }
        let text = |n| std::fs::read_to_string(dir.join(n)).map_err(|e| e.to_string());
        let ck = text(CERT)
            .and_then(|t| pem_chain(&t))
            .and_then(|c| {
                let s = self.secret(false)?;
                certified(c, pem_key(&text(KEY)?, s.as_deref())?)
            })
            .map_err(|e| io::Error::other(format!("{}: {e}", cert.display())))?;
        if let Some(i) = ck.cert.first().and_then(|c| info(c)) {
            eprintln!(
                "certificate: {} (issuer {}), valid until {} UTC{}",
                i.subject,
                i.issuer,
                i.not_after,
                if i.expired { ", EXPIRED" } else { "" }
            );
        }
        self.set(ck);
        Ok(())
    }

    /// Looks for a new `server.pem` every minute (a renewal written by
    /// `basecraft-server certificate import` or by hand).
    pub fn watch(self: &Arc<Self>) {
        if self.dir.is_none() {
            return;
        }
        let me = self.clone();
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(std::time::Duration::from_secs(60));
                if let Err(e) = me.reload() {
                    eprintln!("certificate: {e}");
                }
            }
        });
    }

    /// The certificate presented now.
    pub fn info(&self) -> Option<Info> {
        let c = self.current.read().ok()?.clone();
        info(c.cert.first()?)
    }

    /// Imports a certificate (and its intermediates) with its key, or
    /// with the key of the last signing request: checked, written to the
    /// folder, presented at once. An expired certificate is refused
    /// unless `allow_expired`. `password` opens an encrypted key; the key
    /// is written encrypted with the server's secret.
    pub fn import(
        &self,
        cert: &str,
        key: Option<&str>,
        password: Option<&str>,
        intermediates: Option<&str>,
        allow_expired: bool,
    ) -> Result<Info, String> {
        let dir = self
            .dir
            .as_ref()
            .ok_or("no certificate folder: start with --certs DIR")?;
        let s = self.secret(true)?.ok_or("no secret")?;
        let key = match key.filter(|k| !k.trim().is_empty()) {
            Some(k) => pem_key(k, password)?,
            None => {
                let t = std::fs::read_to_string(dir.join(REQUEST_KEY))
                    .map_err(|_| "no private key, and no signing request made here")?;
                pem_key(&t, Some(&s))?
            }
        };
        let key_pem = seal(&key, &s)?;
        let (ck, chain) = check(cert, key, intermediates, allow_expired)?;
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let i = ck
            .cert
            .first()
            .and_then(|c| info(c))
            .ok_or("unreadable certificate")?;
        write_private(&dir.join(KEY), &key_pem).map_err(|e| e.to_string())?;
        std::fs::write(dir.join(CERT), chain).map_err(|e| e.to_string())?;
        if let Ok(mut s) = self.seen.lock() {
            *s = std::fs::metadata(dir.join(CERT))
                .and_then(|m| m.modified())
                .ok();
        }
        self.set(ck);
        Ok(i)
    }

    /// Removes the imported certificate: a self-signed one is presented.
    pub fn delete(&self) -> Result<(), String> {
        let dir = self.dir.as_ref().ok_or("no certificate folder")?;
        if !dir.join(CERT).exists() {
            return Err("no imported certificate".into());
        }
        for n in [CERT, KEY] {
            std::fs::remove_file(dir.join(n)).map_err(|e| e.to_string())?;
        }
        self.set(self_signed(&self.names).map_err(|e| e.to_string())?);
        Ok(())
    }
}

/// The certificate and the PEM to write, checked (`import`).
fn check(
    cert: &str,
    key: PrivateKeyDer<'static>,
    intermediates: Option<&str>,
    allow_expired: bool,
) -> Result<(CertifiedKey, String), String> {
    let mut chain_pem = cert.trim().to_string() + "\n";
    if let Some(i) = intermediates.filter(|i| !i.trim().is_empty()) {
        chain_pem += i.trim();
        chain_pem += "\n";
    }
    let ck = certified(pem_chain(&chain_pem)?, key)?;
    let i = ck
        .cert
        .first()
        .and_then(|c| info(c))
        .ok_or("unreadable certificate")?;
    if i.expired && !allow_expired {
        return Err(format!("the certificate expired on {} UTC", i.not_after));
    }
    Ok((ck, chain_pem))
}

/// A certificate signing request for `subject` (`/CN=host/O=…/C=…`,
/// FileMaker Server's form), with a new elliptic-curve key
/// (`prime256v1`, the default, or `secp384r1`). The key and the request
/// go to `dir`, the key encrypted with the secret (`secret`, else the
/// one of `dir`; made when missing); returns the request as PEM.
pub fn request(
    dir: &Path,
    secret_file: Option<&Path>,
    subject: &str,
    curve: Option<&str>,
) -> Result<String, String> {
    let alg = match curve.unwrap_or("prime256v1") {
        "prime256v1" => &rcgen::PKCS_ECDSA_P256_SHA256,
        "secp384r1" => &rcgen::PKCS_ECDSA_P384_SHA384,
        c => {
            return Err(format!(
                "curve {c} is not supported (prime256v1, secp384r1)"
            ));
        }
    };
    let mut dn = rcgen::DistinguishedName::new();
    let mut cn = None;
    for part in subject.split('/').filter(|p| !p.trim().is_empty()) {
        let (k, v) = part
            .split_once('=')
            .ok_or_else(|| format!("{part:?} is not NAME=value"))?;
        let t = match k.trim().to_ascii_uppercase().as_str() {
            "CN" => rcgen::DnType::CommonName,
            "O" => rcgen::DnType::OrganizationName,
            "OU" => rcgen::DnType::OrganizationalUnitName,
            "C" => rcgen::DnType::CountryName,
            "ST" => rcgen::DnType::StateOrProvinceName,
            "L" => rcgen::DnType::LocalityName,
            k => {
                return Err(format!(
                    "{k} is not supported in a subject (CN, O, OU, C, ST, L)"
                ));
            }
        };
        if t == rcgen::DnType::CommonName {
            cn = Some(v.trim().to_string());
        }
        dn.push(t, v.trim());
    }
    let cn = cn.ok_or("the subject needs a CN (the server's host name)")?;
    // The host name also as a subject alternative name: browsers and
    // FileMaker Pro check that one.
    let mut params = rcgen::CertificateParams::new(vec![cn]).map_err(|e| e.to_string())?;
    params.distinguished_name = dn;
    let key = rcgen::KeyPair::generate_for(alg).map_err(|e| e.to_string())?;
    let csr = params
        .serialize_request(&key)
        .and_then(|c| c.pem())
        .map_err(|e| e.to_string())?;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = secret_file.map_or_else(|| dir.join(SECRET), Path::to_path_buf);
    let s = secret(&path, true)?.ok_or("no secret")?;
    let sealed = seal(&PrivateKeyDer::Pkcs8(key.serialize_der().into()), &s)?;
    write_private(&dir.join(REQUEST_KEY), &sealed).map_err(|e| e.to_string())?;
    std::fs::write(dir.join(REQUEST), &csr).map_err(|e| e.to_string())?;
    Ok(csr)
}

/// [`Certs::import`] for a folder, the server not running or picking it
/// up within a minute (`basecraft-server certificate import`).
pub fn import_files(
    dir: &Path,
    secret: Option<&Path>,
    cert: &str,
    key: Option<&str>,
    password: Option<&str>,
    intermediates: Option<&str>,
    allow_expired: bool,
) -> Result<Info, String> {
    let c = Certs {
        dir: Some(dir.to_path_buf()),
        secret: Some(secret.map_or_else(|| dir.join(SECRET), Path::to_path_buf)),
        names: Vec::new(),
        current: RwLock::new(Arc::new(
            self_signed(&["localhost".into()]).map_err(|e| e.to_string())?,
        )),
        seen: Mutex::default(),
    };
    c.import(cert, key, password, intermediates, allow_expired)
}

/// A TLS configuration presenting `certs`' certificate, which may change.
pub fn server_config(certs: Arc<Certs>) -> io::Result<ServerConfig> {
    ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .map(|b| b.with_no_client_auth().with_cert_resolver(certs))
        .map_err(io::Error::other)
}

// A few fields of an X.509 certificate (RFC 5280 §4.1), read from DER.

/// Tag, contents, rest.
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    let l0 = usize::from(*b.get(1)?);
    let (len, head) = if l0 < 0x80 {
        (l0, 2)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let len = b
            .get(2..2 + n)?
            .iter()
            .fold(0, |l, &x| l << 8 | usize::from(x));
        (len, 2 + n)
    };
    let end = head.checked_add(len)?;
    Some((tag, b.get(head..end)?, &b[end..]))
}

/// `CN=…, O=…` of a Name.
fn name(mut n: &[u8]) -> String {
    let mut out = Vec::new();
    while let Some((_, set, rest)) = tlv(n) {
        n = rest;
        let mut atvs = set;
        while let Some((_, atv, more)) = tlv(atvs) {
            atvs = more;
            let Some((_, oid, after)) = tlv(atv) else {
                continue;
            };
            let Some((_, val, _)) = tlv(after) else {
                continue;
            };
            let label = match oid {
                [0x55, 0x04, 0x03] => "CN",
                [0x55, 0x04, 0x06] => "C",
                [0x55, 0x04, 0x07] => "L",
                [0x55, 0x04, 0x08] => "ST",
                [0x55, 0x04, 0x0A] => "O",
                [0x55, 0x04, 0x0B] => "OU",
                _ => continue,
            };
            out.push(format!("{label}={}", String::from_utf8_lossy(val)));
        }
    }
    out.join(", ")
}

/// `YYYYMMDDHHMMSS` of a UTCTime or GeneralizedTime.
fn time(tag: u8, t: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(t).ok()?.trim_end_matches('Z');
    let full = match tag {
        0x17 if s.len() >= 12 => {
            let yy: u32 = s[..2].parse().ok()?;
            format!("{}{s}", if yy < 50 { "20" } else { "19" })
        }
        0x18 if s.len() >= 14 => s.to_string(),
        _ => return None,
    };
    let full = full.get(..14)?;
    full.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| full.to_string())
}

/// Now, UTC, as `YYYYMMDDHHMMSS`.
fn now() -> String {
    let secs = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs()) as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Days to a civil date (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}{m:02}{d:02}{:02}{:02}{:02}",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

/// Subject, issuer and end of validity of a DER certificate.
pub fn info(der: &[u8]) -> Option<Info> {
    let (_, cert, _) = tlv(der)?;
    let (_, tbs, _) = tlv(cert)?;
    let (tag, _, rest) = tlv(tbs)?;
    // The version is optional ([0]).
    let r = if tag == 0xA0 { rest } else { tbs };
    let (_, _, r) = tlv(r)?; // serial number
    let (_, _, r) = tlv(r)?; // signature algorithm
    let (_, issuer, r) = tlv(r)?;
    let (_, validity, r) = tlv(r)?;
    let (_, subject, _) = tlv(r)?;
    let (_, _, v) = tlv(validity)?;
    let (tag, t, _) = tlv(v)?;
    let t = time(tag, t)?;
    let shown = format!(
        "{}-{}-{} {}:{}:{}",
        &t[..4],
        &t[4..6],
        &t[6..8],
        &t[8..10],
        &t[10..12],
        &t[12..14]
    );
    Some(Info {
        subject: name(subject),
        issuer: name(issuer),
        expired: t < now(),
        not_after: shown,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The files that hold passwords are their owner's alone, whatever
    /// was there before.
    #[cfg(unix)]
    #[test]
    fn private_files_have_mode_600() {
        use std::os::unix::fs::PermissionsExt;
        let p = std::env::temp_dir().join(format!("bcsrv-private-{}.json", std::process::id()));
        assert!(std::fs::write(&p, "old").is_ok());
        assert!(std::fs::write(p.with_extension("tmp"), "left").is_ok());
        assert!(write_private(&p, "new").is_ok());
        let mode = std::fs::metadata(&p).map(|m| m.permissions().mode() & 0o777);
        assert_eq!(mode.ok(), Some(0o600));
        let _ = std::fs::remove_file(&p);
    }

    fn ok<T, E: fmt::Display>(r: Result<T, E>) -> T {
        r.unwrap_or_else(|e| panic!("{e}"))
    }

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("bcsrv-certs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// A certificate for `key`, issued by itself.
    fn cert_for(key: &rcgen::KeyPair, cn: &str, expired: bool) -> String {
        let mut p = ok(rcgen::CertificateParams::new(vec![cn.to_string()]));
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name.push(rcgen::DnType::CommonName, cn);
        p.distinguished_name
            .push(rcgen::DnType::OrganizationName, "Test Org");
        if expired {
            p.not_before = rcgen::date_time_ymd(2000, 1, 1);
            p.not_after = rcgen::date_time_ymd(2001, 1, 1);
        }
        ok(p.self_signed(key)).pem()
    }

    fn current_subject(c: &Certs) -> String {
        c.info().map(|i| i.subject).unwrap_or_default()
    }

    #[test]
    fn dates_and_names() {
        assert_eq!(
            time(0x17, b"491231235959Z").as_deref(),
            Some("20491231235959")
        );
        assert_eq!(
            time(0x17, b"500101000000Z").as_deref(),
            Some("19500101000000")
        );
        assert_eq!(
            time(0x18, b"40960101000000Z").as_deref(),
            Some("40960101000000")
        );
        let n = now();
        assert_eq!(n.len(), 14);
        assert!(n.as_str() > "20260101000000" && n.as_str() < "21000101000000");
        let key = ok(rcgen::KeyPair::generate());
        let pem = cert_for(&key, "host.example", false);
        let der = ok(pem_chain(&pem)).remove(0);
        let i = info(&der).unwrap_or_else(|| panic!("no info"));
        assert_eq!(i.subject, "CN=host.example, O=Test Org");
        assert_eq!(i.issuer, i.subject);
        assert!(!i.expired && i.not_after.starts_with("4096-01-01"));
        let old = ok(pem_chain(&cert_for(&key, "old", true))).remove(0);
        let i = info(&old).unwrap_or_else(|| panic!("no info"));
        assert!(i.expired);
        assert_eq!(i.not_after, "2001-01-01 00:00:00");
    }

    /// A signing request, then its certificate imported without a key;
    /// a mismatched key and an expired certificate refused; the folder's
    /// certificate presented at the next start; deleted: self-signed.
    #[test]
    fn request_import_renew_delete() {
        let d = dir("flow");
        let certs = ok(Certs::open(
            Some(d.clone()),
            None,
            vec!["self.local".into()],
        ));
        assert_eq!(current_subject(&certs), "CN=self.local");
        assert!(request(&d, None, "/O=No Name", None).is_err());
        assert!(request(&d, None, "/CN=host.example", Some("secp521r1")).is_err());
        let csr = ok(request(&d, None, "/CN=host.example/O=Test Org/C=FR", None));
        assert!(csr.starts_with("-----BEGIN CERTIFICATE REQUEST-----"));
        // The certificate authority signs it: here, the request's key.
        // Encrypted with the folder's secret.
        let sealed = ok(std::fs::read_to_string(d.join(REQUEST_KEY)));
        assert!(sealed.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
        let s = ok(secret(&d.join(SECRET), false)).unwrap_or_default();
        let key = ok(rcgen::KeyPair::try_from(&ok(pem_key(&sealed, Some(&s)))));
        let other = ok(rcgen::KeyPair::generate());
        let mismatched = certs.import(
            &cert_for(&key, "host.example", false),
            Some(&other.serialize_pem()),
            None,
            None,
            false,
        );
        assert!(mismatched.is_err());
        let expired = cert_for(&key, "host.example", true);
        assert!(certs.import(&expired, None, None, None, false).is_err());
        let i = ok(certs.import(
            &cert_for(&key, "host.example", false),
            None,
            None,
            None,
            false,
        ));
        assert_eq!(i.subject, "CN=host.example, O=Test Org");
        assert_eq!(current_subject(&certs), "CN=host.example, O=Test Org");
        assert!(d.join(CERT).exists() && d.join(KEY).exists());
        // Renewal: a new certificate for the same key, with an intermediate.
        let ca = ok(rcgen::KeyPair::generate());
        let chain = cert_for(&ca, "Test CA", false);
        ok(certs.import(
            &cert_for(&key, "host2.example", false),
            None,
            None,
            Some(&chain),
            false,
        ));
        assert_eq!(current_subject(&certs), "CN=host2.example, O=Test Org");
        assert_eq!(
            ok(pem_chain(&ok(std::fs::read_to_string(d.join(CERT))))).len(),
            2
        );
        // Next start: the folder's certificate.
        let again = ok(Certs::open(
            Some(d.clone()),
            None,
            vec!["self.local".into()],
        ));
        assert_eq!(current_subject(&again), "CN=host2.example, O=Test Org");
        // Written by the command line while running: picked up on reload.
        std::thread::sleep(std::time::Duration::from_millis(20));
        ok(import_files(
            &d,
            None,
            &cert_for(&key, "host3.example", false),
            None,
            None,
            None,
            false,
        ));
        ok(again.reload());
        assert_eq!(current_subject(&again), "CN=host3.example, O=Test Org");
        ok(again.delete());
        assert_eq!(current_subject(&again), "CN=self.local");
        assert!(again.delete().is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// An encrypted PKCS #8 key imported with its password: stored
    /// encrypted with the server's secret (never in clear), read back at
    /// the next start; a wrong or missing password is a clean error.
    #[test]
    fn encrypted_key_round_trip() {
        let d = dir("enc");
        let secret_file = dir("enc-secret").join("cert.secret");
        let certs = ok(Certs::open(
            Some(d.clone()),
            Some(secret_file.clone()),
            vec!["self.local".into()],
        ));
        let key = ok(rcgen::KeyPair::generate());
        let der = PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let pw = "test-only pässword";
        let enc = ok(seal(&der, pw));
        assert!(enc.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
        // Decrypted: the same key.
        assert_eq!(ok(pem_key(&enc, Some(pw))).secret_der(), der.secret_der());
        let cert = cert_for(&key, "enc.example", false);
        for bad in [None, Some(""), Some("wrong password")] {
            let e = certs
                .import(&cert, Some(&enc), bad, None, false)
                .err()
                .unwrap_or_default();
            assert!(e.contains("password"), "{e}");
            assert!(!e.contains(pw));
        }
        assert!(!d.join(KEY).exists());
        // With text around the PEM block, as some tools write it.
        let framed = format!(
            "Bag Attributes
{enc}"
        );
        ok(certs.import(&cert, Some(&framed), Some(pw), None, false));
        assert_eq!(current_subject(&certs), "CN=enc.example, O=Test Org");
        let stored = ok(std::fs::read_to_string(d.join(KEY)));
        assert!(stored.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
        assert_ne!(stored, enc, "sealed again with the secret");
        assert!(secret_file.exists() && !d.join(SECRET).exists());
        let s = ok(secret(&secret_file, false)).unwrap_or_default();
        assert_eq!(s.len(), 64);
        assert_eq!(
            ok(pem_key(&stored, Some(&s))).secret_der(),
            der.secret_der()
        );
        assert!(pem_key(&stored, Some(pw)).is_err());
        // Next start: read with the secret.
        let again = ok(Certs::open(
            Some(d.clone()),
            Some(secret_file.clone()),
            vec!["self.local".into()],
        ));
        assert_eq!(current_subject(&again), "CN=enc.example, O=Test Org");
        // Without the secret the key cannot be read.
        assert!(Certs::open(Some(d.clone()), None, vec!["x".into()]).is_err());
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(secret_file.parent().unwrap_or(&d));
    }
}
