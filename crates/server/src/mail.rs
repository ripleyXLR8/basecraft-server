//! E-mail notifications (HOST-03, docs/admin/backups.md §3.6): a small
//! SMTP client (RFC 5321) over TLS, implicit on port 465 ("SSL") or
//! after STARTTLS on port 587 ("TLS"), with AUTH PLAIN or LOGIN. The
//! settings follow FileMaker Server's e-mail notification settings
//! (public Claris documentation): SMTP server, port, authentication,
//! security, user, password, From, Reply-To and To addresses.
//!
//! The password goes to the SMTP server only, over TLS, and never into
//! the log or an error message.

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::settings::Settings;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    None,
    /// TLS from the start (port 465).
    Ssl,
    /// STARTTLS (port 587).
    StartTls,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Auth {
    None,
    Plain,
    Login,
}

/// The SMTP settings (section `email` of the settings).
#[derive(Clone)]
pub struct Smtp {
    pub server: String,
    pub port: u16,
    pub security: Security,
    pub auth: Auth,
    pub user: String,
    pub password: String,
    pub from: String,
    pub reply_to: Option<String>,
    /// The server's own recipients ("To Address"): they get every failed
    /// schedule when `notify` is on.
    pub to: Vec<String>,
    /// "Send Email Notifications".
    pub notify: bool,
    /// The certificate authorities trusted (webpki-roots by default).
    pub roots: Arc<RootCertStore>,
}

impl std::fmt::Debug for Smtp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Smtp({}:{})", self.server, self.port)
    }
}

/// A list of addresses: a JSON list, or text separated by commas or
/// semicolons.
pub fn addresses(s: &str) -> Vec<String> {
    s.split([',', ';'])
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .map(str::to_string)
        .collect()
}

fn check_address(a: &str) -> Result<(), String> {
    if a.contains('@') && !a.contains(['<', '>', '\r', '\n', ' ', ',']) {
        Ok(())
    } else {
        Err(format!("{a:?} is not an e-mail address"))
    }
}

impl Smtp {
    /// The settings' SMTP server; `None` when there is none.
    pub fn from_settings(st: &Settings) -> Result<Option<Smtp>, String> {
        let Some(server) = st.text("email", "smtpServer").filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        let word = |k: &str| st.text("email", k).unwrap_or_default().to_lowercase();
        let security = match word("smtpSecurity").as_str() {
            "" | "none" => Security::None,
            "ssl" => Security::Ssl,
            "tls" | "starttls" => Security::StartTls,
            x => return Err(format!("email.smtpSecurity: {x:?} is none, ssl or tls")),
        };
        let auth = match word("smtpAuth").as_str() {
            "" | "none" => Auth::None,
            "plain" => Auth::Plain,
            "login" => Auth::Login,
            x => return Err(format!("email.smtpAuth: {x:?} is none, plain or login")),
        };
        let from = st.text("email", "from").unwrap_or_default();
        check_address(&from).map_err(|e| format!("email.from: {e}"))?;
        let to = addresses(&st.text("email", "to").unwrap_or_default());
        for a in &to {
            check_address(a).map_err(|e| format!("email.to: {e}"))?;
        }
        let reply_to = st.text("email", "replyTo").filter(|r| !r.is_empty());
        if let Some(r) = &reply_to {
            check_address(r).map_err(|e| format!("email.replyTo: {e}"))?;
        }
        let port = match st.int("email", "smtpPort") as u16 {
            // The Admin Console changes the port with the security.
            25 if security == Security::Ssl => 465,
            25 if security == Security::StartTls => 587,
            p => p,
        };
        Ok(Some(Smtp {
            server,
            port,
            security,
            auth,
            user: st.text("email", "smtpUser").unwrap_or_default(),
            password: st.text("email", "smtpPassword").unwrap_or_default(),
            from,
            reply_to,
            to,
            notify: st.flag("email", "notifications"),
            roots: Arc::new(RootCertStore::from_iter(
                webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
            )),
        }))
    }

    /// Sends one message to `to`.
    pub fn send(&self, to: &[String], subject: &str, body: &str) -> Result<(), String> {
        if to.is_empty() {
            return Err("no recipient".into());
        }
        for a in to {
            check_address(a)?;
        }
        if self.auth != Auth::None && self.security == Security::None {
            return Err(
                "SMTP authentication needs SSL or TLS: the password is not sent in clear".into(),
            );
        }
        // Each address of the name in turn (localhost: ::1, then 127.0.0.1).
        let addrs = (self.server.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|e| format!("{}: {e}", self.server))?;
        let mut last = format!("{}: no address", self.server);
        let mut sock = None;
        for a in addrs {
            match TcpStream::connect_timeout(&a, Duration::from_secs(30)) {
                Ok(s) => {
                    sock = Some(s);
                    break;
                }
                Err(e) => last = format!("{}:{}: {e}", self.server, self.port),
            }
        }
        let sock = sock.ok_or(last)?;
        let t = Some(Duration::from_secs(60));
        sock.set_read_timeout(t).map_err(|e| e.to_string())?;
        sock.set_write_timeout(t).map_err(|e| e.to_string())?;
        let mut w = match self.security {
            Security::Ssl => self.tls(sock)?,
            _ => Wire::Plain(sock),
        };
        w.expect(220)?;
        let me = crate::logs::host_name();
        let ehlo = format!("EHLO {}", if me.is_empty() { "localhost" } else { &me });
        w.command(&ehlo, 250)?;
        if self.security == Security::StartTls {
            w.command("STARTTLS", 220)?;
            let Wire::Plain(sock) = w else {
                return Err("STARTTLS twice".into());
            };
            w = self.tls(sock)?;
            w.command(&ehlo, 250)?;
        }
        let b64 = |s: &[u8]| crate::fmsadmin::b64(s);
        match self.auth {
            Auth::None => {}
            Auth::Plain => {
                let token = b64(format!("\0{}\0{}", self.user, self.password).as_bytes());
                w.secret(&format!("AUTH PLAIN {token}"), 235)?;
            }
            Auth::Login => {
                w.command("AUTH LOGIN", 334)?;
                w.secret(&b64(self.user.as_bytes()), 334)?;
                w.secret(&b64(self.password.as_bytes()), 235)?;
            }
        }
        w.command(&format!("MAIL FROM:<{}>", self.from), 250)?;
        for a in to {
            w.command(&format!("RCPT TO:<{a}>"), 250)?;
        }
        w.command("DATA", 354)?;
        let msg = self.message(to, subject, body);
        w.write_all(msg.as_bytes())
            .and_then(|()| w.write_all(b".\r\n"))
            .map_err(|e| e.to_string())?;
        w.expect(250)?;
        // The message is accepted; a failed QUIT changes nothing.
        let _ = w.command("QUIT", 221);
        Ok(())
    }

    fn tls(&self, sock: TcpStream) -> Result<Wire, String> {
        let cfg =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .with_root_certificates(self.roots.clone())
                .with_no_client_auth();
        let name = ServerName::try_from(self.server.clone()).map_err(|e| e.to_string())?;
        let conn = ClientConnection::new(Arc::new(cfg), name).map_err(|e| e.to_string())?;
        Ok(Wire::Tls(Box::new(StreamOwned::new(conn, sock))))
    }

    /// The message (RFC 5322), lines ending with CRLF, dot-stuffed.
    fn message(&self, to: &[String], subject: &str, body: &str) -> String {
        let one_line = |s: &str| s.replace(['\r', '\n'], " ");
        let subject = one_line(subject);
        let subject = if subject.is_ascii() {
            subject
        } else {
            format!("=?utf-8?B?{}?=", crate::fmsadmin::b64(subject.as_bytes()))
        };
        let mut m = format!(
            "Date: {}\r\nFrom: <{}>\r\nTo: {}\r\n",
            date(SystemTime::now(), ::calc::functions::utc_offset_secs()),
            self.from,
            to.iter()
                .map(|a| format!("<{a}>"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        if let Some(r) = &self.reply_to {
            m += &format!("Reply-To: <{r}>\r\n");
        }
        m += &format!(
            "Subject: {subject}\r\nMIME-Version: 1.0\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             Content-Transfer-Encoding: 8bit\r\n\r\n"
        );
        for l in body.lines() {
            if l.starts_with('.') {
                m.push('.');
            }
            m += l;
            m += "\r\n";
        }
        m
    }
}

/// `Thu, 10 Dec 2026 14:03:00 +0100` (RFC 5322 §3.3).
fn date(t: SystemTime, offset: i64) -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
        + offset;
    let l = crate::schedule::LocalTime::from_secs(secs);
    format!(
        "{}, {} {} {} {:02}:{:02}:{:02} {}{:02}{:02}",
        DAYS[l.weekday as usize % 7],
        l.day,
        MONTHS[(l.month as usize + 11) % 12],
        l.year,
        l.minute / 60,
        l.minute % 60,
        secs.rem_euclid(60),
        if offset < 0 { '-' } else { '+' },
        offset.abs() / 3600,
        offset.abs() % 3600 / 60,
    )
}

/// The connection to the SMTP server, in clear or in TLS.
enum Wire {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for Wire {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        match self {
            Wire::Plain(s) => s.read(b),
            Wire::Tls(s) => s.read(b),
        }
    }
}

impl Write for Wire {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        match self {
            Wire::Plain(s) => s.write(b),
            Wire::Tls(s) => s.write(b),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Wire::Plain(s) => s.flush(),
            Wire::Tls(s) => s.flush(),
        }
    }
}

impl Wire {
    /// One reply (`250-…` lines, then `250 …`): its code and last line.
    fn reply(&mut self) -> Result<(u16, String), String> {
        loop {
            let mut line = Vec::new();
            let mut b = [0u8; 1];
            while !line.ends_with(b"\n") {
                match self.read(&mut b) {
                    Ok(0) => return Err("the SMTP server closed the connection".into()),
                    Ok(_) => line.push(b[0]),
                    Err(e) => return Err(format!("SMTP: {e}")),
                }
                if line.len() > 4096 {
                    return Err("SMTP: reply line too long".into());
                }
            }
            let text = String::from_utf8_lossy(&line).trim_end().to_string();
            let code = text
                .get(..3)
                .and_then(|c| c.parse().ok())
                .ok_or_else(|| format!("SMTP: bad reply {text:?}"))?;
            if text.as_bytes().get(3) != Some(&b'-') {
                return Ok((code, text));
            }
        }
    }

    /// Reads a reply; an error unless its code is `want` (251 too for 250).
    fn expect(&mut self, want: u16) -> Result<(), String> {
        let (code, text) = self.reply()?;
        if code == want || (want == 250 && code == 251) {
            Ok(())
        } else {
            Err(format!("SMTP server: {text}"))
        }
    }

    fn command(&mut self, line: &str, want: u16) -> Result<(), String> {
        self.write_all(format!("{line}\r\n").as_bytes())
            .and_then(|()| self.flush())
            .map_err(|e| format!("SMTP: {e}"))?;
        self.expect(want)
            .map_err(|e| format!("{e} (after {})", line.split(' ').next().unwrap_or("")))
    }

    /// A command carrying the password: its text is in no error.
    fn secret(&mut self, line: &str, want: u16) -> Result<(), String> {
        self.write_all(format!("{line}\r\n").as_bytes())
            .and_then(|()| self.flush())
            .map_err(|e| format!("SMTP: {e}"))?;
        let (code, text) = self.reply()?;
        if code == want {
            Ok(())
        } else {
            Err(format!("SMTP authentication refused: {text}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::CertificateDer;
    use rustls::{ServerConfig, ServerConnection};
    use std::net::TcpListener;

    fn ok<T, E: std::fmt::Display>(r: Result<T, E>) -> T {
        r.unwrap_or_else(|e| panic!("{e}"))
    }

    enum Side {
        Plain(TcpStream),
        Tls(Box<StreamOwned<ServerConnection, TcpStream>>),
    }

    impl Side {
        fn line(&mut self) -> String {
            let mut l = Vec::new();
            let mut b = [0u8; 1];
            while !l.ends_with(b"\r\n") {
                let n = match self {
                    Side::Plain(s) => s.read(&mut b),
                    Side::Tls(s) => s.read(&mut b),
                };
                if !matches!(n, Ok(1)) {
                    break;
                }
                l.push(b[0]);
            }
            String::from_utf8_lossy(&l).trim_end().to_string()
        }

        fn say(&mut self, t: &str) {
            let t = format!("{t}\r\n");
            let _ = match self {
                Side::Plain(s) => s.write_all(t.as_bytes()),
                Side::Tls(s) => s.write_all(t.as_bytes()).and_then(|()| s.flush()),
            };
        }
    }

    /// A fake SMTP server on 127.0.0.1 for one session: TLS from the
    /// start or after STARTTLS; accepts `user`/`pass` only. Returns its
    /// port and the session's lines (commands and message).
    fn fake(
        implicit: bool,
        user: &'static str,
        pass: &'static str,
    ) -> (
        u16,
        Arc<RootCertStore>,
        std::thread::JoinHandle<Vec<String>>,
    ) {
        let ck = ok(rcgen::generate_simple_self_signed(vec!["localhost".into()]));
        let mut roots = RootCertStore::empty();
        ok(roots.add(ck.cert.der().clone()));
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into());
        let cfg = Arc::new(ok(ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .and_then(|b| {
            b.with_no_client_auth()
                .with_single_cert(vec![CertificateDer::from(ck.cert.der().to_vec())], key)
        })));
        let l = ok(TcpListener::bind("127.0.0.1:0"));
        let port = ok(l.local_addr()).port();
        let h = std::thread::spawn(move || {
            let mut seen = Vec::new();
            let Ok((sock, _)) = l.accept() else {
                return seen;
            };
            let _ = sock.set_read_timeout(Some(Duration::from_secs(10)));
            let tls = |s: TcpStream| {
                let c = ServerConnection::new(cfg.clone())
                    .map(|c| Side::Tls(Box::new(StreamOwned::new(c, s))));
                c.unwrap_or_else(|e| panic!("{e}"))
            };
            let mut s = if implicit {
                tls(sock)
            } else {
                Side::Plain(sock)
            };
            s.say("220 fake ESMTP");
            let b64 = |t: &str| {
                crate::dataapi::base64_decode(t)
                    .map(|v| String::from_utf8_lossy(&v).into_owned())
                    .unwrap_or_default()
            };
            loop {
                let l = s.line();
                if l.is_empty() {
                    break;
                }
                seen.push(l.clone());
                let verb = l.split(' ').next().unwrap_or("").to_uppercase();
                match verb.as_str() {
                    "EHLO" => {
                        s.say("250-fake");
                        if matches!(s, Side::Plain(_)) {
                            s.say("250-STARTTLS");
                        } else {
                            s.say("250-AUTH PLAIN LOGIN");
                        }
                        s.say("250 8BITMIME");
                    }
                    "STARTTLS" => {
                        s.say("220 go ahead");
                        let Side::Plain(sock) = s else { break };
                        s = tls(sock);
                    }
                    "AUTH" if l.starts_with("AUTH PLAIN ") => {
                        let t = b64(&l[11..]);
                        let good = t == format!("\0{user}\0{pass}");
                        s.say(if good {
                            "235 ok"
                        } else {
                            "535 bad credentials"
                        });
                    }
                    "AUTH" => {
                        s.say("334 VXNlcm5hbWU6");
                        let u = s.line();
                        s.say("334 UGFzc3dvcmQ6");
                        let p = s.line();
                        seen.push(format!("login {}", b64(&u)));
                        let good = b64(&u) == user && b64(&p) == pass;
                        s.say(if good {
                            "235 ok"
                        } else {
                            "535 bad credentials"
                        });
                    }
                    "MAIL" | "RCPT" => s.say("250 ok"),
                    "DATA" => {
                        s.say("354 go");
                        loop {
                            let m = s.line();
                            if m == "." || m.is_empty() {
                                break;
                            }
                            seen.push(m);
                        }
                        s.say("250 queued");
                    }
                    "QUIT" => {
                        s.say("221 bye");
                        break;
                    }
                    _ => s.say("500 what"),
                }
            }
            seen
        });
        (port, Arc::new(roots), h)
    }

    fn smtp(port: u16, roots: Arc<RootCertStore>, security: Security, auth: Auth) -> Smtp {
        Smtp {
            server: "localhost".into(),
            port,
            security,
            auth,
            user: "mailer".into(),
            password: "test-only secret".into(),
            from: "fms@example.com".into(),
            reply_to: Some("admin@example.com".into()),
            to: vec![],
            notify: false,
            roots,
        }
    }

    #[test]
    fn implicit_tls_auth_plain() {
        let (port, roots, h) = fake(true, "mailer", "test-only secret");
        let m = smtp(port, roots, Security::Ssl, Auth::Plain);
        let to = vec!["a@example.com".to_string(), "b@example.com".to_string()];
        ok(m.send(
            &to,
            "Schedule \"Nightly\" completed",
            "line one\n.dot line\n",
        ));
        let seen = ok(h.join().map_err(|_| "fake server panicked"));
        assert!(
            seen.contains(&"MAIL FROM:<fms@example.com>".to_string()),
            "{seen:?}"
        );
        assert!(seen.contains(&"RCPT TO:<b@example.com>".to_string()));
        assert!(seen.contains(&"Subject: Schedule \"Nightly\" completed".to_string()));
        assert!(seen.contains(&"Reply-To: <admin@example.com>".to_string()));
        assert!(seen.contains(&"..dot line".to_string()), "dot-stuffed");
        assert_eq!(seen.last().map(String::as_str), Some("QUIT"));
    }

    #[test]
    fn starttls_auth_login() {
        let (port, roots, h) = fake(false, "mailer", "test-only secret");
        let m = smtp(port, roots, Security::StartTls, Auth::Login);
        ok(m.send(&["a@example.com".into()], "Gr\u{fc}\u{df}e", "body"));
        let seen = ok(h.join().map_err(|_| "fake server panicked"));
        let i = seen.iter().position(|l| l == "STARTTLS");
        let j = seen.iter().position(|l| l == "login mailer");
        assert!(i.is_some() && j > i, "{seen:?}");
        assert!(seen.iter().any(|l| l.starts_with("Subject: =?utf-8?B?")));
    }

    /// A refused password: a clean error, without the password; no
    /// password over a connection in clear.
    #[test]
    fn errors() {
        let (port, roots, h) = fake(true, "mailer", "another one");
        let m = smtp(port, roots.clone(), Security::Ssl, Auth::Plain);
        let e = m
            .send(&["a@example.com".into()], "s", "b")
            .err()
            .unwrap_or_default();
        assert!(
            e.contains("authentication refused") && e.contains("535"),
            "{e}"
        );
        assert!(!e.contains("test-only secret"));
        let _ = h.join();
        let m = smtp(1, roots.clone(), Security::None, Auth::Login);
        assert!(
            m.send(&["a@example.com".into()], "s", "b")
                .is_err_and(|e| e.contains("clear"))
        );
        // The fake server's certificate is not trusted by default.
        let (port, _, h) = fake(true, "mailer", "test-only secret");
        let mut m = smtp(port, roots, Security::Ssl, Auth::None);
        m.roots = Arc::new(RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        ));
        assert!(m.send(&["a@example.com".into()], "s", "b").is_err());
        let _ = h.join();
        assert!(m.send(&["not an address".into()], "s", "b").is_err());
    }

    #[test]
    fn settings_and_date() {
        let st = ok(Settings::parse(
            r#"{"email": {"smtpServer": "smtp.example.com", "smtpSecurity": "TLS",
                "smtpAuth": "login", "from": "fms@example.com",
                "to": "a@example.com; b@example.com", "notifications": true}}"#,
        ));
        let m = ok(Smtp::from_settings(&st)).unwrap_or_else(|| panic!("no smtp"));
        assert_eq!(
            (m.port, m.security, m.auth),
            (587, Security::StartTls, Auth::Login)
        );
        assert_eq!(m.to, ["a@example.com", "b@example.com"]);
        assert!(m.notify && m.reply_to.is_none());
        assert!(ok(Smtp::from_settings(&Settings::default())).is_none());
        let bad = ok(Settings::parse(
            r#"{"email": {"smtpServer": "x", "smtpSecurity": "maybe", "from": "a@b"}}"#,
        ));
        assert!(Smtp::from_settings(&bad).is_err());
        assert_eq!(
            date(
                SystemTime::UNIX_EPOCH + Duration::from_secs(1_797_000_000),
                3600
            ),
            "Fri, 11 Dec 2026 15:40:00 +0100"
        );
    }

    /// Schedules mail their result: a completed one to its own
    /// addresses; a failed one also to the server's addresses when
    /// notifications are on.
    #[test]
    fn schedules_send_their_result() {
        use crate::schedule::{Scheduler, parse};
        let run = |file: &str, notify: bool, ok_expected: bool| {
            let (port, roots, h) = fake(true, "mailer", "test-only secret");
            let mut m = smtp(port, roots, Security::Ssl, Auth::Login);
            m.notify = notify;
            m.to = vec!["admin@example.com".into()];
            let mut sched = Scheduler::new(Arc::new(crate::hosting::Host::default()), None, None);
            sched.mail = Some(m);
            let s = ok(parse(file)).remove(0);
            assert_eq!(sched.run(&s), ok_expected);
            ok(h.join().map_err(|_| "fake server panicked"))
        };
        let seen = run(
            r#"{"schedules": [{"name": "Hello", "send_email": "ops@example.com",
                "message": {"text": "hi"}}]}"#,
            false,
            true,
        );
        assert!(
            seen.contains(&"RCPT TO:<ops@example.com>".to_string()),
            "{seen:?}"
        );
        assert!(
            seen.iter()
                .any(|l| l.starts_with("Subject:") && l.ends_with("schedule \"Hello\" completed"))
        );
        // No backup folder: the backup fails; no addresses of its own.
        let seen = run(
            r#"{"schedules": [{"name": "Nightly", "backup": {}}]}"#,
            true,
            false,
        );
        assert!(
            seen.contains(&"RCPT TO:<admin@example.com>".to_string()),
            "{seen:?}"
        );
        assert!(
            seen.iter()
                .any(|l| l.ends_with("schedule \"Nightly\" failed"))
        );
    }
}
