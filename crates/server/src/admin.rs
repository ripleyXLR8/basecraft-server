//! The FileMaker Admin API v2 (API-03, docs/admin/admin-api.md) on the
//! HTTPS port: `/fmi/admin/api/v2/…`, from the public Claris
//! documentation. One server administrator (SEC-05) whose name and
//! password hash are in a file made by `basecraft-server admin-password`;
//! a Basic login gets a bearer token that lapses after 15 minutes unused.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use serde_json::{Map, Value as Json, json};

use crate::dataapi::{self, Reply, Req};
use crate::hosting::{Action, FileState, Hosted};
use crate::schedule::LocalTime;
use crate::{Config, lock};

/// PBKDF2 rounds of a new administrator password hash.
pub const ROUNDS: u32 = 600_000;

const OK: u32 = 0;
const UNAVAILABLE: u32 = 3;
const BAD_LOGIN: u32 = 212;
const NO_FILE: u32 = 802;
const BAD_TOKEN: u32 = 952;
const BAD_PARAMETER: u32 = 960;

/// The server administrator: a name and a password hash, never the
/// password.
pub struct Account {
    pub user: String,
    hash: String,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// `pbkdf2-sha256$<rounds>$<salt>$<hash>` (hex) of `password`, with a
/// random 16-octet salt.
pub fn hash_password(password: &str, rounds: u32) -> Result<String, String> {
    let salt = dataapi::random_token().map_err(|_| "no random source")?;
    let salt = &salt[..32];
    let h =
        pbkdf2::pbkdf2_hmac_array::<sha2::Sha256, 32>(password.as_bytes(), salt.as_bytes(), rounds);
    Ok(format!("pbkdf2-sha256${rounds}${salt}${}", hex(&h)))
}

fn verify(stored: &str, password: &str) -> bool {
    let mut p = stored.split('$');
    let (Some("pbkdf2-sha256"), Some(rounds), Some(salt), Some(want)) =
        (p.next(), p.next(), p.next(), p.next())
    else {
        return false;
    };
    let (Ok(rounds), Some(want)) = (rounds.parse::<u32>(), unhex(want)) else {
        return false;
    };
    let got =
        pbkdf2::pbkdf2_hmac_array::<sha2::Sha256, 32>(password.as_bytes(), salt.as_bytes(), rounds);
    // Constant time.
    want.len() == got.len() && want.iter().zip(got).fold(0, |d, (a, b)| d | (a ^ b)) == 0
}

impl Account {
    /// Reads the administrator file: `{"user": …, "password": <hash>}`.
    pub fn load(path: &Path) -> Result<Account, String> {
        let t = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let j: Json = serde_json::from_str(&t).map_err(|e| format!("{}: {e}", path.display()))?;
        match (j["user"].as_str(), j["password"].as_str()) {
            (Some(u), Some(h)) if !u.is_empty() && h.starts_with("pbkdf2-sha256$") => Ok(Account {
                user: u.to_string(),
                hash: h.to_string(),
            }),
            _ => Err(format!(
                "{}: needs \"user\" and a \"password\" hash made by `basecraft-server admin-password`",
                path.display()
            )),
        }
    }

    /// Writes the administrator file for `user` and `password`.
    pub fn save(path: &Path, user: &str, password: &str, rounds: u32) -> Result<(), String> {
        let j = json!({"user": user, "password": hash_password(password, rounds)?});
        let text = serde_json::to_string_pretty(&j).map_err(|e| e.to_string())?;
        std::fs::write(path, text + "\n").map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn check(&self, user: &str, password: &str) -> bool {
        // The hash is computed whatever the name, so that a wrong name
        // takes as long as a wrong password.
        let ok = verify(&self.hash, password);
        ok && user == self.user
    }
}

/// Admin API sessions and the settings the API changes.
pub struct State {
    /// Token → last use.
    sessions: Mutex<HashMap<String, Instant>>,
    /// A token unused this long lapses (public Claris documentation).
    pub idle: Duration,
    /// `PATCH /server/status` STOPPED: every file closed.
    stopped: AtomicBool,
    /// `PATCH /fmdapi/config`; saved in the settings (`dataAPI.enabled`).
    data_api_off: AtomicBool,
    /// One edit of the schedule file at a time.
    schedule_edit: Mutex<()>,
}

impl Default for State {
    fn default() -> Self {
        State {
            sessions: Mutex::default(),
            idle: dataapi::IDLE,
            stopped: AtomicBool::new(false),
            data_api_off: AtomicBool::new(false),
            schedule_edit: Mutex::default(),
        }
    }
}

impl State {
    pub fn data_api_enabled(&self) -> bool {
        !self.data_api_off.load(Ordering::Relaxed)
    }

    pub fn set_data_api(&self, on: bool) {
        self.data_api_off.store(!on, Ordering::Relaxed);
    }
}

fn text(code: u32) -> &'static str {
    match code {
        OK => "OK",
        UNAVAILABLE => "Command is unavailable",
        BAD_LOGIN => "Invalid user account and/or password",
        NO_FILE => "Database not found",
        BAD_TOKEN => "Invalid token",
        BAD_PARAMETER => "Parameter is invalid",
        _ => "Unknown error",
    }
}

/// The documented envelope: `response`, and `messages` of `code` (text)
/// and `text`. Error codes and texts are (to verify).
fn reply(status: u16, code: u32, response: Json) -> Reply {
    reply_text(status, code, text(code), response)
}

fn reply_text(status: u16, code: u32, msg: &str, response: Json) -> Reply {
    let body = json!({
        "response": response,
        "messages": [{"code": code.to_string(), "text": msg}],
    });
    Reply {
        status,
        content_type: "application/json; charset=utf-8",
        headers: Vec::new(),
        body: body.to_string().into_bytes(),
    }
}

fn ok(response: Json) -> Reply {
    reply(200, OK, response)
}

fn bad(msg: &str) -> Reply {
    reply_text(400, BAD_PARAMETER, msg, json!({}))
}

fn conflict(msg: &str) -> Reply {
    reply_text(409, UNAVAILABLE, msg, json!({}))
}

/// Answers a request under `/fmi/admin/`. `local`: the peer is on this
/// machine, the one case where a login may travel without TLS.
pub fn handle(cfg: &Config, req: &Req, local: bool) -> Reply {
    let (path, query) = req.target.split_once('?').unwrap_or((req.target, ""));
    let seg: Option<Vec<String>> = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| dataapi::percent_decode(s, false))
        .collect();
    let Some(seg) = seg else {
        return reply(404, UNAVAILABLE, json!({}));
    };
    let seg: Vec<&str> = seg.iter().map(String::as_str).collect();
    let ["fmi", "admin", "api", "v2", rest @ ..] = seg.as_slice() else {
        return reply(404, UNAVAILABLE, json!({}));
    };
    if !req.tls && !local {
        return reply_text(403, UNAVAILABLE, "The Admin API needs HTTPS", json!({}));
    }
    match (req.method, rest) {
        ("POST", ["user", "auth"]) => return login(cfg, req),
        ("DELETE", ["user", "auth", token]) => return logout(cfg, token),
        _ => {}
    }
    if let Err(r) = session(cfg, req) {
        return r;
    }
    let body = if req.method == "GET" || req.method == "DELETE" {
        dataapi::query_params(query)
    } else if req.body.iter().all(u8::is_ascii_whitespace) {
        json!({})
    } else {
        match serde_json::from_slice::<Json>(req.body) {
            Ok(j @ Json::Object(_)) => j,
            _ => return bad("The body is not a JSON object"),
        }
    };
    match (req.method, rest) {
        ("GET", ["server", "metadata"]) => ok(json!({
            "serverName": cfg.server_name,
            "serverID": cfg.server_id,
            "productName": "basecraft-server",
            "version": env!("CARGO_PKG_VERSION"),
        })),
        ("GET", ["server", "status"]) => ok(json!({"status": server_status(cfg)})),
        ("PATCH", ["server", "status"]) => set_server_status(cfg, &body),
        ("GET", ["server", "config", "general"]) => ok(settings_of(cfg, "general")),
        ("PATCH", ["server", "config", "general"]) => change(cfg, "general", &body),
        ("GET", ["server", "config", "security"]) => ok(json!({
            "requireSecureDB": settings_of(cfg, "security")["requireSecureDB"],
        })),
        ("PATCH", ["server", "config", "security"]) => {
            match body
                .as_object()
                .map(|o| o.keys().all(|k| k == "requireSecureDB"))
            {
                Some(true) => match change(cfg, "security", &body) {
                    r if r.status == 200 => ok(json!({
                        "requireSecureDB": settings_of(cfg, "security")["requireSecureDB"],
                    })),
                    r => r,
                },
                _ => bad("only requireSecureDB can be set"),
            }
        }
        ("GET", ["fmdapi", "config"]) => ok(json!({"enabled": cfg.admin_api.data_api_enabled()})),
        ("PATCH", ["fmdapi", "config"]) => match body["enabled"].as_bool() {
            Some(on) => match cfg.change_settings("dataAPI", &json!({"enabled": on})) {
                Ok(_) => ok(json!({"enabled": on})),
                Err(e) => bad(&e),
            },
            None => bad("enabled must be true or false"),
        },
        ("POST", ["server", "backup"]) => backup(cfg, &body),
        ("GET", ["databases"]) => databases(cfg),
        ("PATCH", ["databases"]) => {
            let mut out = Vec::new();
            for f in cfg.host.files.iter().filter(|f| !removed(f)) {
                match act(cfg, f, &body) {
                    Ok(()) | Err((409, _)) => out.push(short_db(f)),
                    Err((_, m)) => return bad(m),
                }
            }
            ok(json!({"databases": out}))
        }
        ("PATCH", ["databases", id]) => match file(cfg, id) {
            Some(f) => match act(cfg, f, &body) {
                Ok(()) => ok(json!({"database": short_db(f)})),
                Err((409, m)) => conflict(m),
                Err((_, m)) => bad(m),
            },
            None => reply(404, NO_FILE, json!({})),
        },
        ("DELETE", ["databases", id]) => match file(cfg, id) {
            Some(f) => remove(cfg, f),
            None => reply(404, NO_FILE, json!({})),
        },
        ("GET", ["clients"]) => clients(cfg),
        ("DELETE", ["clients", id]) => {
            let grace = body["graceTime"]
                .as_str()
                .and_then(|g| g.parse::<u64>().ok())
                .unwrap_or(0);
            let msg = body["messageText"].as_str().unwrap_or_default();
            match id.parse::<u32>() {
                Ok(c) if cfg.disconnect(c, Duration::from_secs(grace)) => {
                    // ponytail: the text is not shown in FileMaker Pro: how
                    // FileMaker Server sends it was not captured.
                    eprintln!("admin api: client {c} disconnected in {grace} s, message {msg:?}");
                    ok(json!({"client": {"id": id}}))
                }
                _ => reply(404, UNAVAILABLE, json!({})),
            }
        }
        ("POST", ["clients", _, "message"]) => reply_text(
            501,
            UNAVAILABLE,
            "Messages to FileMaker Pro clients are not supported",
            json!({}),
        ),
        ("GET", ["schedules"]) => schedules(cfg, None),
        ("GET", ["schedules", id]) => schedules(cfg, Some(id)),
        ("POST", ["schedules", kind @ ("backup" | "filemakerscript")]) => {
            edit_schedules(cfg, None, kind, &body)
        }
        ("PATCH", ["schedules", id]) => edit_schedules(cfg, Some(id), "", &body),
        ("DELETE", ["schedules", id]) => edit_schedules(cfg, Some(id), "delete", &body),
        // Licences and everything else the reference lists.
        _ => reply_text(
            501,
            UNAVAILABLE,
            "Not supported by basecraft-server",
            json!({}),
        ),
    }
}

fn settings_of(cfg: &Config, section: &str) -> Json {
    cfg.settings
        .lock()
        .map(|s| s.section(section))
        .unwrap_or_default()
}

fn change(cfg: &Config, section: &str, body: &Json) -> Reply {
    match cfg.change_settings(section, body) {
        Ok(j) => ok(j),
        Err(e) => bad(&e),
    }
}

/// `POST /server/backup` (basecraft-server's own, for `fmsadmin backup`;
/// not in FileMaker Server's Admin API): an on-demand backup into the
/// default backup folder of every hosted file, or of `databases`, with
/// `keep`, `clone` and `verify`.
fn backup(cfg: &Config, b: &Json) -> Reply {
    let Some(s) = &cfg.scheduler else {
        return conflict("No backup folder: start with --backups DIR");
    };
    let only: Vec<String> = b["databases"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    if let Some(n) = only.iter().find(|n| cfg.host.by_name(n).is_none()) {
        return reply_text(404, NO_FILE, &format!("Database not found: {n}"), json!({}));
    }
    let opts = crate::backup::Options {
        keep: b["keep"].as_u64().unwrap_or(0) as usize,
        verify: b["verify"].as_bool().unwrap_or(false),
        clone: b["clone"].as_bool().unwrap_or(false),
    };
    match s.backup_now(&only, opts) {
        Ok(r) => ok(json!({
            "folder": r.dir.display().to_string(),
            "databases": r.files,
            "failed": r.failed,
        })),
        Err(e) => conflict(&e),
    }
}

fn login(cfg: &Config, req: &Req) -> Reply {
    let Some((user, password)) = dataapi::basic(req) else {
        return reply(401, BAD_LOGIN, json!({}));
    };
    // ponytail: no lock-out after repeated failures; the hash's rounds
    // are the only brake on guessing.
    if !cfg
        .admin
        .as_ref()
        .is_some_and(|a| a.check(&user, &password))
    {
        eprintln!("admin api: login refused");
        return reply(401, BAD_LOGIN, json!({}));
    }
    let Ok(token) = dataapi::random_token() else {
        return reply(500, UNAVAILABLE, json!({}));
    };
    if let Ok(mut s) = cfg.admin_api.sessions.lock() {
        let idle = cfg.admin_api.idle;
        s.retain(|_, t| t.elapsed() < idle);
        s.insert(token.clone(), Instant::now());
    }
    eprintln!("admin api: token {} for {user}", dataapi::short(&token));
    ok(json!({"token": token}))
}

fn logout(cfg: &Config, token: &str) -> Reply {
    let gone = cfg
        .admin_api
        .sessions
        .lock()
        .ok()
        .and_then(|mut s| s.remove(token))
        .is_some_and(|t| t.elapsed() < cfg.admin_api.idle);
    if gone {
        eprintln!("admin api: token {} logged out", dataapi::short(token));
        ok(json!({}))
    } else {
        reply(401, BAD_TOKEN, json!({}))
    }
}

/// The request's bearer token is live: its idle time starts again.
fn session(cfg: &Config, req: &Req) -> Result<(), Reply> {
    let token = req
        .header("Authorization")
        .and_then(|v| v.trim().strip_prefix("Bearer "))
        .unwrap_or_default()
        .trim();
    let mut s = cfg
        .admin_api
        .sessions
        .lock()
        .map_err(|_| reply(500, UNAVAILABLE, json!({})))?;
    match s.get_mut(token) {
        Some(t) if t.elapsed() < cfg.admin_api.idle => {
            *t = Instant::now();
            Ok(())
        }
        Some(_) => {
            s.remove(token);
            Err(reply(401, BAD_TOKEN, json!({})))
        }
        None => Err(reply(401, BAD_TOKEN, json!({}))),
    }
}

fn server_status(cfg: &Config) -> &'static str {
    if cfg.admin_api.stopped.load(Ordering::Relaxed) {
        "STOPPED"
    } else {
        "RUNNING"
    }
}

/// STOPPED closes every file (their clients are disconnected); RUNNING
/// opens every file that was not removed.
fn set_server_status(cfg: &Config, body: &Json) -> Reply {
    let stop = match body["status"].as_str() {
        Some("STOPPED") => true,
        Some("RUNNING") => false,
        _ => return bad("status must be RUNNING or STOPPED"),
    };
    cfg.admin_api.stopped.store(stop, Ordering::Relaxed);
    for f in cfg.host.files.iter().filter(|f| !removed(f)) {
        if stop {
            close(cfg, f);
        } else if f.state() == FileState::Closed {
            f.act(Action::Open);
        }
    }
    eprintln!("admin api: server {}", server_status(cfg));
    ok(json!({"status": server_status(cfg)}))
}

fn removed(f: &Hosted) -> bool {
    f.removed.load(Ordering::Relaxed)
}

fn file<'a>(cfg: &'a Config, id: &str) -> Option<&'a Hosted> {
    let f = cfg.host.by_id(id.parse().ok()?)?;
    (!removed(f)).then_some(f)
}

fn status_name(f: &Hosted) -> &'static str {
    match f.state() {
        FileState::Open => "NORMAL",
        FileState::Paused => "PAUSED",
        FileState::Closed => "CLOSED",
    }
}

fn short_db(f: &Hosted) -> Json {
    json!({"filename": f.name, "id": f.id.to_string(), "status": status_name(f)})
}

/// Clients with file `id` open.
fn clients_of(cfg: &Config, id: u32) -> usize {
    cfg.sessions()
        .iter()
        .filter(|(_, s)| lock(s).files().iter().any(|(f, _)| *f == id))
        .count()
}

fn folder(dir: &Path) -> String {
    let p = dir.display().to_string().replace('\\', "/");
    let scheme = if cfg!(windows) {
        "filewin:/"
    } else {
        "filelinux:"
    };
    format!("{scheme}{}/", p.trim_end_matches('/'))
}

fn databases(cfg: &Config) -> Reply {
    let files: Vec<&Hosted> = cfg.host.files.iter().filter(|f| !removed(f)).collect();
    let list: Vec<Json> = files
        .iter()
        .map(|f| {
            let ext: Vec<String> = f
                .store
                .lock()
                .map(|s| {
                    s.security
                        .extended
                        .iter()
                        .filter(|e| !e.sets.is_empty())
                        .map(|e| e.keyword.clone())
                        .collect()
                })
                .unwrap_or_default();
            json!({
                "id": f.id.to_string(),
                "filename": f.name,
                "folder": folder(&cfg.host.dir),
                "size": std::fs::metadata(cfg.host.dir.join(&f.name)).map_or(0, |m| m.len()),
                "status": status_name(f),
                "clients": clients_of(cfg, f.id),
                "enabledExtPrivileges": ext,
                "isEncrypted": false,
                "hasSavedDecryptKey": false,
                "decryptHint": "",
            })
        })
        .collect();
    let open = files
        .iter()
        .filter(|f| f.state() != FileState::Closed)
        .count();
    ok(json!({"databases": list, "totalDBCount": files.len(), "openDBCount": open}))
}

/// Closes `f` and ends the sessions that have it open.
fn close(cfg: &Config, f: &Hosted) -> bool {
    if f.act(Action::Close).is_none() {
        return false;
    }
    let n = cfg.disconnect_file(f.id);
    eprintln!("admin api: {:?} closed, {n} client(s) disconnected", f.name);
    true
}

/// `PATCH /databases[/{id}]`: `status` OPENED, PAUSED, RESUMED, CLOSED or
/// FLUSHED. Err((409, …)) when the file's state does not allow it.
fn act(cfg: &Config, f: &Hosted, body: &Json) -> Result<(), (u16, &'static str)> {
    let wrong = (409, "Not possible in the database's current state");
    let done = match body["status"].as_str() {
        Some("OPENED") if cfg.admin_api.stopped.load(Ordering::Relaxed) => return Err(wrong),
        Some("OPENED") => f.act(Action::Open).is_some(),
        Some("PAUSED") => f.act(Action::Pause).is_some(),
        Some("RESUMED") => f.act(Action::Resume).is_some(),
        Some("CLOSED") => {
            if let Some(m) = body["messageText"].as_str() {
                eprintln!("admin api: closing {:?}, message {m:?}", f.name);
            }
            close(cfg, f)
        }
        // Every commit is already on disk.
        Some("FLUSHED") => f.state() != FileState::Closed,
        Some(_) => return Err((400, "status is not supported")),
        None => return Err((400, "no status")),
    };
    if done { Ok(()) } else { Err(wrong) }
}

/// Removes a closed file from hosting: it moves to `Removed_by_admin/`
/// inside the database folder; nothing is deleted.
fn remove(cfg: &Config, f: &Hosted) -> Reply {
    if f.state() != FileState::Closed {
        return conflict("Close the database first");
    }
    let dir = &cfg.host.dir;
    let (Some(from), Some(to_dir)) = (
        crate::containers::safe_join(dir, &f.name),
        crate::containers::safe_join(dir, "Removed_by_admin"),
    ) else {
        return reply(500, UNAVAILABLE, json!({}));
    };
    let stem = f.name.strip_suffix(".fmp12").unwrap_or(&f.name);
    let to = (1..)
        .map(|n: u32| match n {
            1 => f.name.clone(),
            n => format!("{stem} {n}.fmp12"),
        })
        .filter_map(|name| crate::containers::safe_join(&to_dir, &name))
        .find(|p| !p.exists());
    let moved = to
        .ok_or_else(|| std::io::Error::other("no free name"))
        .and_then(|to| {
            std::fs::create_dir_all(&to_dir)?;
            std::fs::rename(&from, &to).map(|()| to)
        });
    match moved {
        Ok(to) => {
            f.removed.store(true, Ordering::Relaxed);
            eprintln!("admin api: {:?} removed to {}", f.name, to.display());
            ok(
                json!({"database": {"filename": f.name, "id": f.id.to_string(), "status": "REMOVED"}}),
            )
        }
        Err(e) => {
            eprintln!("admin api: remove {:?}: {e}", f.name);
            reply(500, UNAVAILABLE, json!({}))
        }
    }
}

/// Local time `t` as `YYYY-MM-DD HH:MM:SS` (to verify).
fn stamp(t: SystemTime) -> String {
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let l = LocalTime::from_secs(secs + ::calc::functions::utc_offset_secs());
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        l.year,
        l.month,
        l.day,
        l.minute / 60,
        l.minute % 60,
        secs.rem_euclid(60)
    )
}

fn clients(cfg: &Config) -> Reply {
    let list: Vec<Json> = cfg
        .sessions()
        .iter()
        .map(|(id, s)| {
            let s = lock(s);
            let files: Vec<Json> = s
                .files()
                .into_iter()
                .map(|(fid, who)| {
                    let (account, set) = who.unwrap_or_default();
                    json!({
                        "id": fid.to_string(),
                        "filename": cfg.host.by_id(fid).map(|f| f.name.clone()).unwrap_or_default(),
                        "accountName": account,
                        "privsetName": set,
                        "groupName": "",
                    })
                })
                .collect();
            let up = s.since.elapsed().map_or(0, |d| d.as_secs());
            json!({
                "id": id.to_string(),
                "userName": s.user,
                "computerName": s.machine,
                "ipaddress": s.peer.rsplit_once(':').map_or(s.peer.as_str(), |(ip, _)| ip),
                "macaddress": "",
                "operatingSystem": "",
                "appType": "FMPRO",
                "appVersion": s.product,
                "appLanguage": "",
                "connectTime": stamp(s.since),
                "connectDuration": format!("{:02}:{:02}:{:02}", up / 3600, up / 60 % 60, up % 60),
                "status": "NORMAL",
                "extpriv": "fmapp",
                "concurrent": false,
                "teamLicensed": false,
                "guestFiles": files,
            })
        })
        .collect();
    ok(json!({
        "fmproCount": list.len(),
        "fmgoCount": 0,
        "fmwebdCount": 0,
        "fmconcurrentCount": 0,
        "fmsaseCount": 0,
        "fmxdbcCount": 0,
        "fmmiscCount": 0,
        "clients": list,
    }))
}

// Schedules: the schedule file (HOST-03, docs/admin/backups.md §3) is the
// only store. The API reads it, and each change rewrites it, then the
// scheduler reads it again. Each schedule gets an `id` key in the file.

fn schedule_file(cfg: &Config) -> Result<&PathBuf, Reply> {
    cfg.scheduler
        .as_ref()
        .and_then(|s| s.file.as_ref())
        .ok_or_else(|| conflict("No schedule file: start with --schedules FILE"))
}

fn read_file(path: &Path) -> Result<Json, Reply> {
    let t = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => r#"{"schedules": []}"#.into(),
        Err(_) => return Err(reply(500, UNAVAILABLE, json!({}))),
    };
    let mut j: Json =
        serde_json::from_str(&t).map_err(|_| conflict("The schedule file is not valid JSON"))?;
    if !j["schedules"].is_array() {
        return Err(conflict("The schedule file has no schedules list"));
    }
    // Ids for schedules written by hand.
    let list = j["schedules"].as_array().into_iter().flatten();
    let mut next = 1 + list.filter_map(|s| s["id"].as_u64()).max().unwrap_or(0);
    for s in j["schedules"].as_array_mut().into_iter().flatten() {
        if let Some(o) = s.as_object_mut()
            && !o.get("id").is_some_and(Json::is_u64)
        {
            o.insert("id".into(), json!(next));
            next += 1;
        }
    }
    Ok(j)
}

/// A schedule of the file as the API shows it (field names to verify);
/// script passwords are never shown.
fn api_schedule(s: &Json) -> Json {
    let time = |k: &str, d: &str| s[k].as_str().unwrap_or(d).to_string();
    let today = LocalTime::now();
    let mut o = json!({
        "id": s["id"],
        "name": s["name"],
        "enabled": s["enabled"].as_bool().unwrap_or(true),
        "startTimeStamp": format!("{:04}-{:02}-{:02} {}:00", today.year, today.month, today.day, time("at", "00:00")),
    });
    match s["days"].as_array() {
        Some(d) => {
            let days: Vec<String> = d
                .iter()
                .filter_map(|x| x.as_str())
                .map(|x| x.chars().take(3).collect::<String>().to_uppercase())
                .collect();
            o["weekly"] = json!({"daysOfTheWeek": days});
        }
        None => o["daily"] = json!({"dailyDays": 1}),
    }
    if let Some(n) = s["every_minutes"].as_u64() {
        o["repeatTask"] = json!({"repeatFrequency": n, "repeatInterval": "MINUTES", "endTime": format!("{}:00", time("until", "23:59"))});
    }
    if let b @ Json::Object(_) = &s["backup"] {
        let dbs = b["databases"].as_array().cloned().unwrap_or_default();
        o["backupType"] = json!({
            "resourceType": if dbs.is_empty() { "ALL_DB" } else { "DB_LIST" },
            "databases": dbs,
            "maxBackups": b["keep"].as_u64().unwrap_or(0),
            "backupTarget": b["to"].as_str().unwrap_or(""),
            "clone": b["clone"].as_bool().unwrap_or(false),
            "verify": b["verify"].as_bool().unwrap_or(false),
        });
    }
    if let x @ Json::Object(_) = &s["script"] {
        o["filemakerScriptType"] = json!({
            "resource": x["database"],
            "fmScriptName": x["script"],
            "fmScriptAccount": x["account"],
            "fmScriptParam": x["parameter"].as_str().unwrap_or(""),
            "timeLimit": x["time_limit_minutes"].as_u64().unwrap_or(0),
            "autoAbort": x["abort"].as_bool().unwrap_or(false),
        });
    }
    o
}

fn schedules(cfg: &Config, id: Option<&str>) -> Reply {
    let path = match schedule_file(cfg) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let _one = cfg.admin_api.schedule_edit.lock();
    let j = match read_file(path) {
        Ok(j) => j,
        Err(r) => return r,
    };
    let list = j["schedules"].as_array().into_iter().flatten();
    match id {
        None => ok(json!({"schedules": list.map(api_schedule).collect::<Vec<_>>()})),
        Some(id) => match list.into_iter().find(|s| same_id(s, id)) {
            Some(s) => ok(json!({"schedule": api_schedule(s)})),
            None => reply(404, UNAVAILABLE, json!({})),
        },
    }
}

fn same_id(s: &Json, id: &str) -> bool {
    s["id"].as_u64().is_some_and(|n| id.parse() == Ok(n))
}

/// `HH:MM` from a time stamp `YYYY-MM-DD HH:MM[:SS]` or a time.
fn hhmm(v: &Json) -> Option<String> {
    let t = v.as_str()?.trim();
    let t = t.rsplit(' ').next()?;
    let mut p = t.split(':');
    let (h, m) = (
        p.next()?.parse::<u32>().ok()?,
        p.next()?.parse::<u32>().ok()?,
    );
    (h < 24 && m < 60).then(|| format!("{h:02}:{m:02}"))
}

/// Applies the API fields of `b` onto the file's schedule object `s`.
fn apply(s: &mut Map<String, Json>, b: &Json) -> Result<(), String> {
    for k in ["name", "enabled"] {
        if !b[k].is_null() {
            s.insert(k.into(), b[k].clone());
        }
    }
    if !b["startTimeStamp"].is_null() {
        s.insert(
            "at".into(),
            json!(hhmm(&b["startTimeStamp"]).ok_or("startTimeStamp has no HH:MM time")?),
        );
    }
    if b["daily"].is_object() {
        s.remove("days");
    }
    if let Some(d) = b["weekly"]["daysOfTheWeek"].as_array() {
        s.insert("days".into(), json!(d));
    }
    match &b["repeatTask"] {
        Json::Null => {}
        Json::Object(r) => {
            let n = r
                .get("repeatFrequency")
                .and_then(Json::as_u64)
                .ok_or("repeatTask needs repeatFrequency")?;
            let n = match r.get("repeatInterval").and_then(Json::as_str) {
                Some("HOURS") => n * 60,
                Some("MINUTES") | None => n,
                Some(_) => return Err("repeatInterval is MINUTES or HOURS".into()),
            };
            s.insert("every_minutes".into(), json!(n));
            if let Some(t) = r.get("endTime").and_then(hhmm) {
                s.insert("until".into(), json!(t));
            }
        }
        _ => {
            s.remove("every_minutes");
            s.remove("until");
        }
    }
    let b_ = &b["backupType"];
    if b_.is_object() {
        let mut o = s
            .get("backup")
            .and_then(Json::as_object)
            .cloned()
            .unwrap_or_default();
        let map = [
            ("maxBackups", "keep"),
            ("backupTarget", "to"),
            ("clone", "clone"),
            ("verify", "verify"),
            ("databases", "databases"),
        ];
        for (api, file) in map {
            if !b_[api].is_null() {
                o.insert(file.into(), b_[api].clone());
            }
        }
        if b_["resourceType"] == "ALL_DB" {
            o.remove("databases");
        }
        if o.get("to").is_some_and(|t| t == "") {
            o.remove("to");
        }
        s.insert("backup".into(), Json::Object(o));
    }
    let x = &b["filemakerScriptType"];
    if x.is_object() {
        let mut o = s
            .get("script")
            .and_then(Json::as_object)
            .cloned()
            .unwrap_or_default();
        let map = [
            ("resource", "database"),
            ("fmScriptName", "script"),
            ("fmScriptAccount", "account"),
            ("fmScriptPassword", "password"),
            ("fmScriptParam", "parameter"),
            ("timeLimit", "time_limit_minutes"),
            ("autoAbort", "abort"),
        ];
        for (api, file) in map {
            if !x[api].is_null() {
                o.insert(file.into(), x[api].clone());
            }
        }
        s.insert("script".into(), Json::Object(o));
    }
    Ok(())
}

/// Creates (`id` None, `kind` backup or filemakerscript), edits, runs
/// (`"status": "RUNNING"`, to verify) or deletes (`kind` delete) a
/// schedule, through the schedule file.
fn edit_schedules(cfg: &Config, id: Option<&str>, kind: &str, b: &Json) -> Reply {
    let path = match schedule_file(cfg) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let _one = cfg.admin_api.schedule_edit.lock();
    let mut j = match read_file(path) {
        Ok(j) => j,
        Err(r) => return r,
    };
    let Some(list) = j["schedules"].as_array_mut() else {
        return reply(500, UNAVAILABLE, json!({}));
    };
    let at = id.and_then(|id| list.iter().position(|s| same_id(s, id)));
    let new_id;
    match (id, at) {
        (Some(_), None) => return reply(404, UNAVAILABLE, json!({})),
        (Some(_), Some(i)) if kind == "delete" => {
            new_id = list.remove(i)["id"].clone();
        }
        (Some(_), Some(i)) => {
            new_id = list[i]["id"].clone();
            let Some(s) = list[i].as_object_mut() else {
                return reply(500, UNAVAILABLE, json!({}));
            };
            if let Err(e) = apply(s, b) {
                return bad(&e);
            }
        }
        (None, _) => {
            let needed = if kind == "backup" {
                "backupType"
            } else {
                "filemakerScriptType"
            };
            if !b[needed].is_object() {
                return bad(&format!("{needed} is missing"));
            }
            new_id = json!(
                1 + list
                    .iter()
                    .filter_map(|s| s["id"].as_u64())
                    .max()
                    .unwrap_or(0)
            );
            let mut s = Map::new();
            s.insert("id".into(), new_id.clone());
            if let Err(e) = apply(&mut s, b) {
                return bad(&e);
            }
            list.push(Json::Object(s));
        }
    }
    let run = id.is_some() && kind.is_empty() && b["status"] == "RUNNING";
    let text = match serde_json::to_string_pretty(&j) {
        Ok(t) => t + "\n",
        Err(_) => return reply(500, UNAVAILABLE, json!({})),
    };
    // What the scheduler would refuse is refused here, before writing.
    if let Err(e) = crate::schedule::parse(&text) {
        return bad(&e);
    }
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, &text)
        .and_then(|()| std::fs::rename(&tmp, path))
        .is_err()
    {
        return reply(500, UNAVAILABLE, json!({}));
    }
    let Some(sched) = cfg.scheduler.as_ref() else {
        return reply(500, UNAVAILABLE, json!({}));
    };
    sched.reload();
    eprintln!(
        "admin api: schedule {new_id} {}",
        if kind.is_empty() { "changed" } else { kind }
    );
    let shown = j["schedules"]
        .as_array()
        .and_then(|l| l.iter().find(|s| s["id"] == new_id))
        .map(api_schedule);
    if run {
        let name = shown
            .as_ref()
            .and_then(|s| s["name"].as_str())
            .unwrap_or_default();
        if !sched.run_named(name) {
            return reply(500, UNAVAILABLE, json!({}));
        }
    }
    match shown {
        Some(s) => ok(json!({"schedule": s})),
        None => ok(json!({"schedule": {"id": new_id}})),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_round_trip() {
        let h = hash_password("s3cret pass", 1000).unwrap_or_default();
        assert!(h.starts_with("pbkdf2-sha256$1000$"));
        assert!(!h.contains("s3cret"));
        assert!(verify(&h, "s3cret pass"));
        assert!(!verify(&h, "s3cret pasS"));
        assert!(!verify("plain", "plain"));
        // A new salt each time.
        assert_ne!(h, hash_password("s3cret pass", 1000).unwrap_or_default());
    }

    #[test]
    fn schedule_fields_to_file() {
        let mut s = Map::new();
        let b = json!({
            "name": "Nightly", "enabled": false, "startTimeStamp": "2026-12-04 02:30:00",
            "weekly": {"daysOfTheWeek": ["MON", "FRI"]},
            "repeatTask": {"repeatFrequency": 2, "repeatInterval": "HOURS", "endTime": "06:30:00"},
            "backupType": {"resourceType": "ALL_DB", "maxBackups": 3, "verify": true},
        });
        assert!(apply(&mut s, &b).is_ok());
        let f = Json::Object(s);
        let file = json!({"schedules": [f.clone()]});
        assert_eq!(f["at"], "02:30");
        assert_eq!(f["every_minutes"], 120);
        assert_eq!(f["until"], "06:30");
        assert_eq!(f["backup"]["keep"], 3);
        let text = file.to_string();
        let parsed = crate::schedule::parse(&text).unwrap_or_default();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].days, 0b100010);
        let back = api_schedule(&file["schedules"][0]);
        assert_eq!(back["weekly"]["daysOfTheWeek"], json!(["MON", "FRI"]));
        assert_eq!(back["backupType"]["maxBackups"], 3);
    }
}
