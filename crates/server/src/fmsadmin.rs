//! `basecraft-server fmsadmin` (ADM-02, docs/admin/fmsadmin.md): the
//! commonly used commands of FileMaker Server's `fmsadmin`, from the
//! public Claris documentation. It talks to the server running on this
//! machine through the Admin API (API-03) on the HTTPS port's loopback
//! address, where a login may travel in clear, logged in as the server
//! administrator; it logs out when done.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::ExitCode;
use std::time::Duration;

use serde_json::{Value as Json, json};

use crate::settings::{self, Settings};

pub const HELP: &str = "usage: basecraft-server fmsadmin [options] COMMAND
commands:
  list files|clients|schedules      hosted files, connected clients, schedules
  open|close|pause|resume [FILE...] all files, or those named (name or id)
  disconnect client [ID]            one client, or all of them
  backup [FILE...] [-d FOLDER]      back up now (default backup folder, or FOLDER)
  cancel backup                     stop the running backup
  verify [FILE...]                  consistency check of open files
  remove [FILE...]                  move closed files out of hosting
  send -m MESSAGE [-c ID] [FILE...] message to clients (logged, not shown)
  run|enable|disable|delete schedule ID
  list plugins | plugin list        server plug-ins (none: not supported)
  certificate create SUBJECT        signing request, e.g. /CN=host.example.com
  certificate import CERT [--keyfile KEY [--keyfilepass PASSWORD]] [--intermediateCA CHAIN]
  certificate delete | certificate info
  get serverconfig                  the general settings
  set serverconfig NAME=VALUE...    change general settings
  start|stop|restart server         open or close every hosted file
  status [file NAME | client ID]    the server, a file or a client
  resetpw [-u NEWUSER] [-p NEWPASSWORD]
                                    new Admin Console password, written to the
                                    administrator file (--admin or --config)
  help
options:
  -u USER       the server administrator (asked when missing)
  -p PASSWORD   asked on standard input when missing
  -y            no confirmation (none is asked)
  -s            more columns in lists
  -m MESSAGE    message for close, stop, restart and disconnect
  -t SECONDS    grace time for close, stop, restart (default 90, any value
                accepted) and disconnect
  -f            close, stop, restart: no grace time
  -k N          backups to keep;  -n  clone too;  -x  verify each copy
  -d FOLDER     backup folder (absolute path, or filewin:/D:/Folder/)
  --key PASSWORD  open: the encryption password;  --savekey  save it
  -w SECONDS    give up when the server has not answered by then (close,
                stop, restart: counted after the grace time)
  -h            this help
  -c ID         the client a message is for
  --port N      the server's HTTPS port (default 443, or from --config)
  --config FILE the server's settings file
  --admin FILE  the server administrator file (resetpw)";

#[derive(Default)]
pub struct Opts {
    pub user: Option<String>,
    pub password: Option<String>,
    pub port: Option<u16>,
    pub stats: bool,
    pub message: Option<String>,
    /// `-t`; none given: [`GRACE`] for a close or a stop.
    pub grace: Option<u64>,
    pub force: bool,
    /// `-w`, in seconds.
    pub wait: Option<u64>,
    pub help: bool,
    /// The encryption password of the files to open (`--key`); never
    /// printed.
    pub key: Option<String>,
    pub savekey: bool,
    pub keep: u64,
    pub clone: bool,
    pub verify: bool,
    pub dest: Option<String>,
    pub client: Option<String>,
    pub keyfile: Option<String>,
    /// The private key's password (`--keyfilepass`); never printed.
    pub keyfilepass: Option<String>,
    pub chain: Option<String>,
    /// The server administrator file (`--admin`, or `server.admin` of
    /// `--config`), for `resetpw`.
    pub admin: Option<std::path::PathBuf>,
}

/// The default grace time of close and stop, in seconds (public Claris
/// documentation, where it is also the least; basecraft-server takes a
/// shorter one).
const GRACE: u64 = 90;

/// The grace time of a close or a stop. That `-f` leaves none is
/// documented for the server's stop and restart; for `close`, documented
/// as closing without a confirmation, it is our choice (to verify).
fn grace(o: &Opts) -> u64 {
    match o.force {
        true => 0,
        false => o.grace.unwrap_or(GRACE),
    }
}

/// Splits options from the command words. Short options may be grouped
/// and carry their value (`-ym TEXT`, `-t300`), as in the public Claris
/// documentation.
pub fn parse(args: &[String]) -> Result<(Opts, Vec<String>), String> {
    let mut o = Opts::default();
    let mut words = Vec::new();
    let mut it: std::collections::VecDeque<String> = args.iter().cloned().collect();
    while let Some(mut a) = it.pop_front() {
        let mut short = a.chars();
        if short.next() == Some('-')
            && let Some(c) = short.next().filter(|c| *c != '-')
            && !short.as_str().is_empty()
        {
            let rest = short.as_str();
            if "upmtdckw".contains(c) {
                it.push_front(rest.to_string());
            } else if "ysxnfh".contains(c) {
                it.push_front(format!("-{rest}"));
            } else {
                return Err(format!("unknown option -{c}"));
            }
            a = format!("-{c}");
        }
        let mut val = || it.pop_front().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "-u" | "--username" => o.user = Some(val()?),
            "-p" | "--password" => o.password = Some(val()?),
            "-y" | "--yes" => {}
            "-s" | "--stats" => o.stats = true,
            "-n" | "--clone" => o.clone = true,
            "-x" | "--verify" => o.verify = true,
            "-f" | "--force" => o.force = true,
            "-h" | "--help" => o.help = true,
            "-w" | "--wait" => {
                let s = val()?.parse().ok().filter(|s| *s > 0);
                o.wait = Some(s.ok_or("-w needs seconds")?);
            }
            "--key" => o.key = Some(val()?),
            "--savekey" => o.savekey = true,
            "-m" | "--message" => o.message = Some(val()?),
            "-t" | "--gracetime" => {
                o.grace = Some(val()?.parse().map_err(|_| "-t needs seconds")?);
            }
            "-d" | "--dest" => o.dest = Some(val()?),
            "-c" | "--client" => o.client = Some(val()?),
            "--keyfile" => o.keyfile = Some(val()?),
            "--keyfilepass" => o.keyfilepass = Some(val()?),
            "--intermediateCA" | "--intermediateca" => o.chain = Some(val()?),
            "-k" | "--keep" => o.keep = val()?.parse().map_err(|_| "-k needs a number")?,
            "--port" => o.port = Some(val()?.parse().map_err(|_| "--port needs a port")?),
            "--config" => {
                let s = Settings::load(val()?.as_ref())?;
                o.port = o.port.or(Some(s.int("server", "httpsPort") as u16));
                o.admin = o.admin.take().or(s.text("server", "admin").map(Into::into));
            }
            "--admin" => o.admin = Some(val()?.into()),
            x if x.starts_with('-') && x.len() > 1 => return Err(format!("unknown option {x}")),
            _ => words.push(keyword(&a, words.len())),
        }
    }
    Ok((o, words))
}

/// Command words are case-insensitive (`LIST FILES`); file names and
/// values keep their case.
fn keyword(w: &str, at: usize) -> String {
    const WORDS: [&str; 16] = [
        "backup",
        "plugins",
        "plugin",
        "list",
        "create",
        "import",
        "delete",
        "info",
        "files",
        "clients",
        "schedules",
        "client",
        "file",
        "server",
        "schedule",
        "serverconfig",
    ];
    let l = w.to_lowercase();
    if at == 0 || WORDS.contains(&l.as_str()) {
        l
    } else {
        w.to_string()
    }
}

fn ask(prompt: &str) -> Option<String> {
    eprint!("{prompt}: ");
    let mut l = String::new();
    std::io::stdin().lock().read_line(&mut l).ok()?;
    Some(l.trim_end_matches(['\r', '\n']).to_string())
}

pub fn main(args: &[String]) -> ExitCode {
    let (mut o, words) = match parse(args) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("{e}\n{HELP}");
            return ExitCode::from(2);
        }
    };
    if o.help || words.is_empty() || words[0] == "help" {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    let reset = words[0] == "resetpw";
    if o.user.is_none() && !reset {
        o.user = ask("username");
    }
    if o.password.is_none() {
        o.password = ask(if reset { "new password" } else { "password" });
    }
    let mut out = String::new();
    let r = if reset {
        resetpw(&o, &mut out)
    } else {
        run(&o, &words, &mut out)
    };
    print!("{out}");
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

pub(crate) fn b64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in data.chunks(3) {
        let n = c
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            s.push(if i <= c.len() {
                A[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    s
}

fn pct(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// An Admin API session with the local server.
pub struct Api {
    port: u16,
    auth: String,
    /// The longest wait for a reply.
    wait: Duration,
}

/// The longest wait for a reply, when `-w` does not say.
const WAIT: Duration = Duration::from_secs(600);

impl Api {
    /// The `response` of a request, or the error's code and text.
    pub fn call(&self, method: &str, path: &str, body: Option<Json>) -> Result<Json, String> {
        let body = body.map(|b| b.to_string()).unwrap_or_default();
        self.send(method, path, "application/json", body.as_bytes())
    }

    /// A request with a body of any type (an upload's multipart form).
    pub fn send(&self, method: &str, path: &str, ctype: &str, body: &[u8]) -> Result<Json, String> {
        let mut s = TcpStream::connect(("127.0.0.1", self.port))
            .map_err(|e| format!("no server on port {}: {e}", self.port))?;
        let _ = s.set_read_timeout(Some(self.wait));
        let head = format!(
            "{method} /fmi/admin/api/v2{path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: {}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.auth,
            body.len()
        );
        s.write_all(head.as_bytes())
            .and_then(|()| s.write_all(body))
            .map_err(|e| e.to_string())?;
        let mut r = BufReader::new(s);
        let mut line = String::new();
        r.read_line(&mut line).map_err(|e| e.to_string())?;
        let mut len = 0;
        loop {
            let mut h = String::new();
            r.read_line(&mut h).map_err(|e| e.to_string())?;
            if h.trim().is_empty() {
                break;
            }
            if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                len = v.trim().parse().unwrap_or(0);
            }
        }
        let mut b = vec![0; len];
        r.read_exact(&mut b).map_err(|e| e.to_string())?;
        let j: Json =
            serde_json::from_slice(&b).map_err(|_| format!("bad reply: {}", line.trim()))?;
        let m = &j["messages"][0];
        match m["code"].as_str() {
            Some("0") => Ok(j["response"].clone()),
            Some(c) => Err(format!("{c} ({})", m["text"].as_str().unwrap_or(""))),
            None => Err(format!("bad reply: {}", line.trim())),
        }
    }

    /// Logs in as the administrator.
    pub fn login(port: u16, user: &str, password: &str) -> Result<Api, String> {
        let basic = Api {
            port,
            auth: format!("Basic {}", b64(format!("{user}:{password}").as_bytes())),
            wait: WAIT,
        };
        let r = basic.call("POST", "/user/auth", None)?;
        let token = r["token"].as_str().ok_or("no token")?;
        Ok(Api {
            port,
            auth: format!("Bearer {token}"),
            wait: WAIT,
        })
    }

    pub fn logout(&self) {
        if let Some(t) = self.auth.strip_prefix("Bearer ") {
            let _ = self.call("DELETE", &format!("/user/auth/{t}"), None);
        }
    }
}

/// `resetpw` (public Claris documentation: resets the Admin Console
/// password). FileMaker Server asks for the PIN set at installation;
/// here the right to write the administrator file on this machine stands
/// in for it. The new password (`-p`) replaces the root administrator's,
/// under the name of `-u` or the current one; roles stay. A running
/// server takes it at its next Admin API login.
pub fn resetpw(o: &Opts, out: &mut String) -> Result<(), String> {
    let path = o
        .admin
        .as_deref()
        .ok_or("resetpw needs the administrator file: --admin FILE or --config FILE")?;
    let password = o.password.as_deref().unwrap_or_default();
    if password.chars().count() < 8 {
        return Err("the password needs at least 8 characters".into());
    }
    let old = crate::admin::Account::load(path)?;
    let user = o.user.clone().unwrap_or_else(|| old.user());
    if user.is_empty() {
        return Err("the user name cannot be empty".into());
    }
    // As for the Admin API's root administrator change: a role's name
    // would make the login ambiguous.
    if old
        .roles()
        .iter()
        .any(|r| r.name.eq_ignore_ascii_case(&user))
    {
        return Err(format!("{user} is the name of an administrator role"));
    }
    crate::admin::Account::save(path, &user, password, old.rounds())?;
    out.push_str(&format!(
        "Admin Console password reset for {user}
"
    ));
    Ok(())
}

/// Runs one command; what it prints goes to `out`.
pub fn run(o: &Opts, words: &[String], out: &mut String) -> Result<(), String> {
    let mut api = Api::login(
        o.port.unwrap_or(443),
        o.user.as_deref().unwrap_or_default(),
        o.password.as_deref().unwrap_or_default(),
    )?;
    api.wait = o.wait.map_or(WAIT, Duration::from_secs);
    // These answer after the grace time: given up before, a restart would
    // leave the server stopped.
    if matches!(
        words.first().map(String::as_str),
        Some("close" | "stop" | "restart")
    ) {
        api.wait = api.wait.saturating_add(Duration::from_secs(grace(o)));
    }
    let r = command(&api, o, words, out);
    api.logout();
    r
}

fn s(j: &Json) -> String {
    match j {
        Json::String(s) => s.clone(),
        Json::Null => String::new(),
        x => x.to_string(),
    }
}

fn row(out: &mut String, cols: &[String]) {
    out.push_str(&cols.join("\t"));
    out.push('\n');
}

/// The databases named in `names` (name with or without the extension,
/// or id); all of them when `names` is empty.
fn pick(api: &Api, names: &[String]) -> Result<Vec<Json>, String> {
    let all = api.call("GET", "/databases", None)?["databases"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if names.is_empty() {
        return Ok(all);
    }
    names
        .iter()
        .map(|n| {
            let l = n.to_lowercase();
            all.iter()
                .find(|d| {
                    let f = s(&d["filename"]).to_lowercase();
                    s(&d["id"]) == *n || f == l || f.strip_suffix(".fmp12") == Some(&l)
                })
                .cloned()
                .ok_or(format!("802 (Database not found: {n})"))
        })
        .collect()
}

fn command(api: &Api, o: &Opts, w: &[String], out: &mut String) -> Result<(), String> {
    let word = |i: usize| w.get(i).map_or("", String::as_str);
    match (word(0), word(1)) {
        ("list", "files") => {
            let r = api.call("GET", "/databases", None)?;
            if o.stats {
                row(
                    out,
                    &[
                        "ID",
                        "File",
                        "Clients",
                        "Size",
                        "Status",
                        "Enabled Extended Privileges",
                    ]
                    .map(String::from),
                );
            }
            for d in r["databases"].as_array().into_iter().flatten() {
                if o.stats {
                    let ext: Vec<String> = d["enabledExtPrivileges"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(s)
                        .collect();
                    row(
                        out,
                        &[
                            s(&d["id"]),
                            s(&d["filename"]),
                            s(&d["clients"]),
                            s(&d["size"]),
                            s(&d["status"]),
                            ext.join(" "),
                        ],
                    );
                } else {
                    row(out, &[format!("{}{}", s(&d["folder"]), s(&d["filename"]))]);
                }
            }
        }
        ("list", "clients") => {
            let r = api.call("GET", "/clients", None)?;
            let mut head = vec!["Client ID", "User Name", "Computer Name", "Ext Privilege"];
            if o.stats {
                head.extend(["IP Address", "Connect Time", "Duration", "Files"]);
            }
            row(out, &head.iter().map(|x| x.to_string()).collect::<Vec<_>>());
            for c in r["clients"].as_array().into_iter().flatten() {
                let mut cols = vec![
                    s(&c["id"]),
                    s(&c["userName"]),
                    s(&c["computerName"]),
                    s(&c["extpriv"]),
                ];
                if o.stats {
                    let files: Vec<String> = c["guestFiles"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|f| s(&f["filename"]))
                        .collect();
                    cols.extend([
                        s(&c["ipaddress"]),
                        s(&c["connectTime"]),
                        s(&c["connectDuration"]),
                        files.join(", "),
                    ]);
                }
                row(out, &cols);
            }
        }
        ("list", "schedules") => {
            let r = api.call("GET", "/schedules", None)?;
            let mut head = vec!["ID", "Name", "Type", "Enabled"];
            if o.stats {
                head.extend(["Status", "Last Run", "Last Error", "Next Run"]);
            }
            row(out, &head.iter().map(|x| x.to_string()).collect::<Vec<_>>());
            for x in r["schedules"].as_array().into_iter().flatten() {
                let kind = [
                    ("backupType", "Backup"),
                    ("filemakerScriptType", "Script"),
                    ("scriptSequenceType", "Script Sequence"),
                    ("systemScriptType", "System Script"),
                    ("verifyType", "Verify"),
                    ("messageType", "Message"),
                ]
                .iter()
                .find(|k| x[k.0].is_object())
                .map_or("", |k| k.1);
                let mut cols = vec![s(&x["id"]), s(&x["name"]), kind.into(), s(&x["enabled"])];
                if o.stats {
                    cols.extend(["status", "lastRun", "lastError", "nextRun"].map(|k| s(&x[k])));
                }
                row(out, &cols);
            }
        }
        (verb @ ("open" | "close" | "pause" | "resume"), _) => {
            // The status asked for, and the one the file then has.
            let (status, then) = match verb {
                "open" => ("OPENED", "NORMAL"),
                "close" => ("CLOSED", "CLOSED"),
                "pause" => ("PAUSED", "PAUSED"),
                _ => ("RESUMED", "NORMAL"),
            };
            let mut body = json!({"status": status});
            if verb == "open" {
                if let Some(k) = &o.key {
                    body["key"] = json!(k);
                }
                if o.savekey {
                    body["saveKey"] = json!(true);
                }
            }
            // One grace time for all the files.
            let began = std::time::Instant::now();
            let mut failed = Vec::new();
            if let Some(m) = &o.message {
                body["messageText"] = json!(m);
            }
            for d in pick(api, &w[1..])? {
                let id = s(&d["id"]);
                if verb == "close" {
                    body["graceTime"] = json!(grace(o).saturating_sub(began.elapsed().as_secs()));
                }
                match api.call("PATCH", &format!("/databases/{id}"), Some(body.clone())) {
                    Ok(r) => row(
                        out,
                        &[format!(
                            "{}: {}",
                            s(&d["filename"]),
                            s(&r["database"]["status"])
                        )],
                    ),
                    // Already in that state (a paused file is open), or
                    // one of all the files that cannot be paused or
                    // resumed: a note, not a failure.
                    Err(e)
                        if e.starts_with("3 ")
                            && match verb {
                                "open" => d["status"] != "CLOSED",
                                _ => d["status"] == then || w.len() == 1,
                            } =>
                    {
                        row(
                            out,
                            &[format!("{}: {}", s(&d["filename"]), s(&d["status"]))],
                        )
                    }
                    // The files after it are still done.
                    Err(e) => failed.push(format!("{e}: {}", s(&d["filename"]))),
                }
            }
            if !failed.is_empty() {
                return Err(failed.join("; "));
            }
        }
        ("disconnect", "client") => {
            let ids: Vec<String> = match w.get(2) {
                Some(id) => vec![id.clone()],
                None => api.call("GET", "/clients", None)?["clients"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|c| s(&c["id"]))
                    .collect(),
            };
            for id in ids {
                let mut q = format!("?graceTime={}", o.grace.unwrap_or(0));
                if let Some(m) = &o.message {
                    q += &format!("&messageText={}", pct(m));
                }
                api.call("DELETE", &format!("/clients/{}{q}", pct(&id)), None)?;
                row(out, &[format!("Client {id} disconnected")]);
            }
        }
        ("backup", _) => {
            let body = json!({
                "databases": w[1..],
                "keep": o.keep,
                "clone": o.clone,
                "verify": o.verify,
                "folder": o.dest,
            });
            let r = api.call("POST", "/server/backup", Some(body))?;
            for f in r["databases"].as_array().into_iter().flatten() {
                row(out, &[format!("Backed up: {}", s(f))]);
            }
            row(out, &[format!("Folder: {}", s(&r["folder"]))]);
            if r["failed"].as_array().is_some_and(|f| !f.is_empty()) {
                return Err(format!("verification or clone failed: {}", r["failed"]));
            }
        }
        ("cancel", "backup") => {
            let r = api.call("DELETE", "/server/backup", None)?;
            row(
                out,
                &[if r["cancelled"] == true {
                    "Backup cancelled".into()
                } else {
                    "No backup is running".into()
                }],
            );
        }
        ("verify", _) => {
            let names: Vec<String> = pick(api, &w[1..])?
                .iter()
                .map(|d| s(&d["filename"]))
                .collect();
            let body = json!({"databases": if w.len() > 1 { names } else { vec![] }});
            let r = api.call("POST", "/server/verify", Some(body))?;
            let failed: Vec<String> = r["failed"]
                .as_array()
                .into_iter()
                .flatten()
                .map(s)
                .collect();
            for f in r["databases"].as_array().into_iter().flatten().map(s) {
                let state = if failed.contains(&f) {
                    "FAILED"
                } else {
                    "passed"
                };
                row(out, &[format!("{f}: consistency check {state}")]);
            }
            if !failed.is_empty() {
                return Err(format!("consistency check failed: {}", failed.join(", ")));
            }
        }
        ("remove", _) => {
            let files = pick(api, &w[1..])?;
            for d in files {
                if s(&d["status"]) != "CLOSED" {
                    row(out, &[format!("{}: close it first", s(&d["filename"]))]);
                    continue;
                }
                api.call("DELETE", &format!("/databases/{}", s(&d["id"])), None)?;
                row(out, &[format!("{}: removed", s(&d["filename"]))]);
            }
        }
        ("send", _) => {
            let text = o.message.as_deref().ok_or("send needs -m MESSAGE")?;
            let clients = api.call("GET", "/clients", None)?;
            let files: Vec<String> = match w.len() {
                1 => vec![],
                _ => pick(api, &w[1..])?
                    .iter()
                    .map(|d| s(&d["filename"]))
                    .collect(),
            };
            let to: Vec<String> = clients["clients"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|c| o.client.as_ref().is_none_or(|id| s(&c["id"]) == *id))
                .filter(|c| {
                    files.is_empty()
                        || c["guestFiles"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .any(|f| files.contains(&s(&f["filename"])))
                })
                .map(|c| s(&c["id"]))
                .collect();
            if let Some(id) = &o.client
                && to.is_empty()
            {
                return Err(format!("no client {id}"));
            }
            for id in &to {
                api.call(
                    "POST",
                    &format!("/clients/{}/message", pct(id)),
                    Some(json!({"messageText": text})),
                )?;
            }
            row(out, &[format!("Message sent to {} client(s)", to.len())]);
        }
        (verb @ ("enable" | "disable"), "schedule") if w.len() == 3 => {
            let r = api.call(
                "PATCH",
                &format!("/schedules/{}", pct(&w[2])),
                Some(json!({"enabled": verb == "enable"})),
            )?;
            row(
                out,
                &[format!("Schedule {} {verb}d", s(&r["schedule"]["name"]))],
            );
        }
        ("delete", "schedule") if w.len() == 3 => {
            api.call("DELETE", &format!("/schedules/{}", pct(&w[2])), None)?;
            row(out, &[format!("Schedule {} deleted", w[2])]);
        }
        // basecraft-server runs no server plug-ins (HOST-05): an empty list.
        ("list", "plugins") | ("plugin", "list") => {
            row(out, &["ID", "Name", "Enabled", "Version"].map(String::from));
        }
        ("certificate", "create") if w.len() == 3 => {
            let r = api.call(
                "PATCH",
                "/server/certificate/csr",
                Some(json!({"subject": b64(w[2].as_bytes())})),
            )?;
            out.push_str(&s(&r["csr"]));
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
        ("certificate", "import") if w.len() == 3 => {
            let read = |p: &str| std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"));
            let mut body = json!({"certificate": read(&w[2])?});
            if let Some(k) = &o.keyfile {
                body["privateKey"] = json!(read(k)?);
            }
            if let Some(p) = &o.keyfilepass {
                body["password"] = json!(p);
            }
            if let Some(c) = &o.chain {
                body["intermediateCertificates"] = json!(read(c)?);
            }
            let r = api.call("PATCH", "/server/certificate/import", Some(body))?;
            show_certificate(&r["certificate"], out);
        }
        ("certificate", "delete") => {
            api.call("DELETE", "/server/certificate/delete", None)?;
            row(
                out,
                &["Certificate deleted; a self-signed one is presented".into()],
            );
        }
        ("certificate", "info") => {
            let r = api.call("GET", "/server/certificate/info", None)?;
            show_certificate(&r["certificate"], out);
        }
        ("run", "schedule") if w.len() == 3 => {
            let path = format!("/schedules/{}", pct(&w[2]));
            let r = api.call("PATCH", &path, Some(json!({"status": "RUNNING"})))?;
            // The reply does not wait for a long run: its end is watched here.
            let began = std::time::Instant::now();
            loop {
                let r = &api.call("GET", &path, None)?["schedule"];
                if r["status"] != "RUNNING" {
                    if r["lastError"] != 0 {
                        return Err("the schedule ran and failed: see Event.log".into());
                    }
                    break;
                }
                if began.elapsed() >= api.wait {
                    return Err("the schedule is still running".into());
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            row(
                out,
                &[format!("Schedule {} run", s(&r["schedule"]["name"]))],
            );
        }
        ("get", "serverconfig") => {
            let r = api.call("GET", "/server/config/general", None)?;
            show_config(&r, out);
        }
        ("set", "serverconfig") if w.len() > 2 => {
            let mut body = json!({});
            for kv in &w[2..] {
                let (k, v) = kv
                    .split_once('=')
                    .ok_or(format!("{kv}: NAME=VALUE expected"))?;
                let key = settings::general_key(k.trim()).ok_or(format!("unknown setting {k}"))?;
                body[key] = settings::parse_value(v.trim());
            }
            let r = api.call("PATCH", "/server/config/general", Some(body))?;
            show_config(&r, out);
        }
        (verb @ ("start" | "stop" | "restart"), "server") => {
            let steps: &[&str] = match verb {
                "start" => &["RUNNING"],
                "stop" => &["STOPPED"],
                _ => &["STOPPED", "RUNNING"],
            };
            for st in steps {
                let mut body = json!({"status": st});
                if *st == "STOPPED" {
                    body["graceTime"] = json!(grace(o));
                    if let Some(m) = &o.message {
                        body["messageText"] = json!(m);
                    }
                }
                let r = api.call("PATCH", "/server/status", Some(body))?;
                row(out, &[format!("Server {}", s(&r["status"]))]);
            }
        }
        ("status", "") => {
            let r = api.call("GET", "/server/status", None)?;
            row(out, &[format!("Server: {}", s(&r["status"]))]);
        }
        ("status", "file") if w.len() == 3 => {
            for d in pick(api, &w[2..])? {
                row(
                    out,
                    &[format!(
                        "{}: {}, {} client(s)",
                        s(&d["filename"]),
                        s(&d["status"]),
                        s(&d["clients"])
                    )],
                );
            }
        }
        ("status", "client") if w.len() == 3 => {
            let r = api.call("GET", "/clients", None)?;
            let c = r["clients"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|c| s(&c["id"]) == w[2])
                .ok_or(format!("no client {}", w[2]))?;
            row(
                out,
                &[format!(
                    "Client {}: {} ({}), connected {}",
                    s(&c["id"]),
                    s(&c["userName"]),
                    s(&c["computerName"]),
                    s(&c["connectTime"])
                )],
            );
            for f in c["guestFiles"].as_array().into_iter().flatten() {
                row(
                    out,
                    &[format!(
                        "  {} as {}",
                        s(&f["filename"]),
                        s(&f["accountName"])
                    )],
                );
            }
        }
        _ => return Err(format!("unknown command: {}\n{HELP}", w.join(" "))),
    }
    Ok(())
}

fn show_certificate(c: &Json, out: &mut String) {
    for (k, label) in [
        ("subjectName", "Subject"),
        ("issuerName", "Issuer"),
        ("expirationDate", "Expires"),
    ] {
        row(out, &[format!("{label}: {}", s(&c[k]))]);
    }
}

/// `Name = value` lines, with the `fmsadmin` names where there is one.
fn show_config(r: &Json, out: &mut String) {
    for (k, v) in r.as_object().into_iter().flatten() {
        let name = settings::SERVERCONFIG
            .iter()
            .find(|(_, api)| api == k)
            .map_or(k.as_str(), |(n, _)| n);
        row(out, &[format!("{name} = {}", s(v))]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_and_words() {
        let a: Vec<String> = [
            "-u", "admin", "-p", "pw", "LIST", "Files", "-s", "close", "My File",
        ]
        .map(String::from)
        .into();
        let (o, w) = parse(&a).unwrap_or_default();
        assert_eq!(
            (o.user.as_deref(), o.password.as_deref(), o.stats),
            (Some("admin"), Some("pw"), true)
        );
        assert_eq!(w, ["list", "files", "close", "My File"]);
        let a: Vec<String> = ["PLUGIN", "LIST", "-d", "/b", "-c", "7"]
            .map(String::from)
            .into();
        let (o, w) = parse(&a).unwrap_or_default();
        assert_eq!(
            (o.dest.as_deref(), o.client.as_deref()),
            (Some("/b"), Some("7"))
        );
        assert_eq!(w, ["plugin", "list"]);
        // The letters, grouped options and attached values of the public
        // Claris documentation.
        let a: Vec<String> = [
            "close", "-ym", "see you", "-t300", "-xn", "-fw9", "-k", "-1x", "T",
        ]
        .map(String::from)
        .into();
        assert!(parse(&a).is_err(), "-k takes the next word whatever it is");
        let a: Vec<String> = ["close", "-ym", "-bye", "-t300", "-fw9", "-n", "T"]
            .map(String::from)
            .into();
        let (o, w) = parse(&a).unwrap_or_default();
        assert_eq!((o.message.as_deref(), o.grace), (Some("-bye"), Some(300)));
        assert_eq!((o.force, o.wait), (true, Some(9)));
        assert_eq!((o.clone, o.verify), (true, false));
        assert_eq!(w, ["close", "T"]);
        let (o, _) = parse(&["-x".to_string()]).unwrap_or_default();
        assert_eq!((o.clone, o.verify), (false, true));
        assert!(parse(&["-yq".to_string()]).is_err());
        assert!(parse(&["-q".to_string()]).is_err());
        assert!(parse(&["-t".to_string(), "x".to_string()]).is_err());
    }

    #[test]
    fn encodings() {
        assert_eq!(b64(b"admin:correct horse"), "YWRtaW46Y29ycmVjdCBob3JzZQ==");
        assert_eq!(b64(b"ab"), "YWI=");
        assert_eq!(b64(b"abc"), "YWJj");
        assert_eq!(pct("see you & bye"), "see%20you%20%26%20bye");
    }

    /// ADM-02: `resetpw` writes a new root password into the
    /// administrator file; a running server's account takes it at the
    /// next login, roles and hash rounds kept.
    #[test]
    fn resetpw_replaces_the_root_password() {
        use crate::admin::{Account, Who};
        let path = std::env::temp_dir().join(format!("bcs-resetpw-{}.json", std::process::id()));
        let ok = |r: Result<(), String>| r.unwrap_or_else(|e| panic!("{e}"));
        ok(Account::save(&path, "admin", "first secret", 1000));
        let running = Account::load(&path).unwrap_or_else(|e| panic!("{e}"));
        let mut o = Opts {
            password: Some("short".into()),
            ..Opts::default()
        };
        let mut out = String::new();
        assert!(resetpw(&o, &mut out).is_err(), "no file given");
        o.admin = Some(path.clone());
        assert!(resetpw(&o, &mut out).is_err(), "too short");
        o.password = Some("second secret".into());
        ok(resetpw(&o, &mut out));
        assert_eq!(
            out,
            "Admin Console password reset for admin
"
        );
        assert_eq!(running.check("admin", "first secret"), None);
        assert_eq!(running.check("admin", "second secret"), Some(Who::Root));
        assert_eq!(running.rounds(), 1000);
        // A new name with -u.
        o.user = Some("root".into());
        ok(resetpw(&o, &mut out));
        assert_eq!(running.check("root", "second secret"), Some(Who::Root));
        // An empty name and a role's name are refused; the file stays.
        let t = std::fs::read_to_string(&path).unwrap_or_default();
        let mut j: Json = serde_json::from_str(&t).unwrap_or_default();
        let hash = crate::admin::hash_password("role secret", 1000).unwrap_or_default();
        j["roles"] = json!([{"id": 1, "name": "Ops", "password": hash}]);
        let t = j.to_string();
        ok(std::fs::write(&path, &t).map_err(|e| e.to_string()));
        o.user = Some(String::new());
        assert!(resetpw(&o, &mut out).is_err(), "empty user");
        o.user = Some("ops".into());
        assert!(resetpw(&o, &mut out).is_err(), "a role's name");
        assert_eq!(std::fs::read_to_string(&path).unwrap_or_default(), t);
        let _ = std::fs::remove_file(&path);
    }
}
