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
    /// `PATCH /fmdapi/config`.
    // ponytail: in memory, back on at each start; persist with the other
    // settings once the server has a settings file.
    data_api_off: AtomicBool,
    /// One edit of the schedule file at a time.
    schedule_edit: Mutex<()>,
    /// `PATCH /server/config/general`: the settings kept as given.
    // ponytail: in memory, like the Data API switch.
    general: Mutex<Json>,
    /// `PATCH /server/config/security`: kept, not enforced.
    require_secure_db: AtomicBool,
}

impl Default for State {
    fn default() -> Self {
        State {
            sessions: Mutex::default(),
            idle: dataapi::IDLE,
            stopped: AtomicBool::new(false),
            data_api_off: AtomicBool::new(false),
            schedule_edit: Mutex::default(),
            general: Mutex::new(json!({
                "cacheSize": 512,
                "maxFiles": 256,
                "maxPSOS": 100,
                "openDatabasesOnStart": true,
                "onlyOpenLastOpenedDatabases": false,
                "autostartDBS": true,
                "autostartWPE": false,
                "autostartAIServer": false,
            })),
            require_secure_db: AtomicBool::new(false),
        }
    }
}

impl State {
    pub fn data_api_enabled(&self) -> bool {
        !self.data_api_off.load(Ordering::Relaxed)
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
    // Multipart, not JSON.
    if let ("POST", ["databases", "upload"]) = (req.method, rest) {
        return upload(cfg, req);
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
        ("GET", ["server", "config", "general"]) => ok(general(cfg)),
        ("PATCH", ["server", "config", "general"]) => set_general(cfg, &body),
        ("GET", ["server", "config", "security"]) => ok(json!({
            "requireSecureDB": cfg.admin_api.require_secure_db.load(Ordering::Relaxed)
        })),
        ("PATCH", ["server", "config", "security"]) => match body["requireSecureDB"].as_bool() {
            Some(on) => {
                cfg.admin_api.require_secure_db.store(on, Ordering::Relaxed);
                eprintln!("admin api: requireSecureDB {on} (kept, not enforced)");
                ok(json!({"requireSecureDB": on}))
            }
            None => bad("requireSecureDB must be true or false"),
        },
        ("GET", ["fmdapi", "config"]) => ok(json!({"enabled": cfg.admin_api.data_api_enabled()})),
        ("PATCH", ["fmdapi", "config"]) => match body["enabled"].as_bool() {
            Some(on) => {
                cfg.admin_api.data_api_off.store(!on, Ordering::Relaxed);
                eprintln!(
                    "admin api: Data API {}",
                    if on { "enabled" } else { "disabled" }
                );
                ok(json!({"enabled": on}))
            }
            None => bad("enabled must be true or false"),
        },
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
        ("GET", ["databases", id]) => match file(cfg, id) {
            Some(f) => download(f),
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
        ("POST", ["clients", id, "message"]) => message_client(cfg, id, &body),
        ("GET", ["schedules"]) => schedules(cfg, None),
        ("GET", ["schedules", id]) => schedules(cfg, Some(id)),
        ("POST", ["schedules"]) => {
            let source = dataapi::query_params(query)["source"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            edit_schedules(cfg, Some(&source), "duplicate", &body)
        }
        ("POST", ["schedules", "scriptsequence"]) => reply_text(
            501,
            UNAVAILABLE,
            "Script sequence schedules are not supported",
            json!({}),
        ),
        ("POST", ["schedules", kind]) => edit_schedules(cfg, None, kind, &body),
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

/// `GET /server/config/general`.
fn general(cfg: &Config) -> Json {
    let mut g = cfg
        .admin_api
        .general
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| json!({}));
    g["maxProConnections"] = json!(cfg.host.max_clients.load(Ordering::Relaxed));
    g["useSchedules"] = json!(
        cfg.scheduler
            .as_ref()
            .is_some_and(|s| !s.paused.load(Ordering::Relaxed))
    );
    g
}

/// `PATCH /server/config/general`, with the public reference's bounds.
/// `maxProConnections` and `useSchedules` take effect at once; the
/// others are kept and shown, as this server has no cache, file-count,
/// server-script or start-up settings of its own.
fn set_general(cfg: &Config, b: &Json) -> Reply {
    let ints = [
        ("cacheSize", 64, u64::MAX),
        ("maxFiles", 1, 256),
        ("maxProConnections", 0, 2000),
        ("maxPSOS", 0, 500),
    ];
    let bools = [
        "openDatabasesOnStart",
        "onlyOpenLastOpenedDatabases",
        "useSchedules",
        "autostartDBS",
        "autostartWPE",
        "autostartAIServer",
    ];
    let Some(m) = b.as_object() else {
        return bad("The body is not a JSON object");
    };
    for (k, v) in m {
        let fine = match ints.iter().find(|i| i.0 == k) {
            Some((_, lo, hi)) => v.as_u64().is_some_and(|n| (*lo..=*hi).contains(&n)),
            None => bools.contains(&k.as_str()) && v.is_boolean(),
        };
        if !fine {
            return bad(&format!("{k} is not a valid value"));
        }
    }
    if b["useSchedules"] == true && cfg.scheduler.is_none() {
        return conflict("No schedules: start with --schedules FILE or --backups DIR");
    }
    if let Some(n) = b["maxProConnections"].as_u64() {
        cfg.host.max_clients.store(n as usize, Ordering::Relaxed);
    }
    if let (Some(on), Some(s)) = (b["useSchedules"].as_bool(), &cfg.scheduler) {
        s.paused.store(!on, Ordering::Relaxed);
    }
    if let Ok(mut g) = cfg.admin_api.general.lock() {
        for (k, v) in m {
            g[k] = v.clone();
        }
    }
    eprintln!(
        "admin api: general settings changed: {}",
        Json::Object(m.clone())
    );
    ok(general(cfg))
}

/// `POST /clients/{id}/message`: logged. How FileMaker Server shows a
/// message in FileMaker Pro was not captured, so it is not sent.
fn message_client(cfg: &Config, id: &str, b: &Json) -> Reply {
    let text = b["messageText"].as_str().unwrap_or_default();
    if text.trim().is_empty() || text.chars().count() > 200 {
        return bad("messageText needs 1 to 200 characters");
    }
    let known = id
        .parse::<u32>()
        .is_ok_and(|c| cfg.sessions().iter().any(|(x, _)| *x == c));
    if !known {
        return reply(404, UNAVAILABLE, json!({}));
    }
    // ponytail: logged only; deliver once the back-channel message is captured.
    eprintln!("admin api: message for client {id}: {text:?} (not shown in FileMaker Pro)");
    ok(json!({"client": {"id": id}}))
}

/// CRC-32 (IEEE) of `data`, for the zip a download is sent in.
fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
    }
    !c
}

/// A zip archive holding `name` with `data`, stored (not compressed).
fn zip_one(name: &str, data: &[u8]) -> Option<Vec<u8>> {
    let size = u32::try_from(data.len()).ok().filter(|s| *s < u32::MAX)?;
    let n = u16::try_from(name.len()).ok()?;
    let crc = crc32(data);
    // Version 2.0, flag 0x800 (UTF-8 name), stored, no date.
    let common = |out: &mut Vec<u8>| {
        for v in [20u16, 0x800, 0, 0, 0] {
            out.extend(v.to_le_bytes());
        }
        out.extend(crc.to_le_bytes());
        out.extend(size.to_le_bytes());
        out.extend(size.to_le_bytes());
        out.extend(n.to_le_bytes());
        out.extend(0u16.to_le_bytes());
    };
    let mut out = Vec::with_capacity(data.len() + 2 * name.len() + 100);
    out.extend(0x0403_4b50u32.to_le_bytes());
    common(&mut out);
    out.extend(name.as_bytes());
    out.extend(data);
    let central = u32::try_from(out.len()).ok()?;
    out.extend(0x0201_4b50u32.to_le_bytes());
    out.extend(20u16.to_le_bytes());
    common(&mut out);
    // Comment length, disk, internal and external attributes, offset.
    out.extend([0u8; 10]);
    out.extend(0u32.to_le_bytes());
    let dir_size = u32::try_from(out.len()).ok()? - central;
    out.extend(0x0605_4b50u32.to_le_bytes());
    out.extend([0u8; 4]);
    out.extend(1u16.to_le_bytes());
    out.extend(1u16.to_le_bytes());
    out.extend(dir_size.to_le_bytes());
    out.extend(central.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    Some(out)
}

/// `GET /databases/{id}`: the file as of its last commit, read under its
/// store lock, in a zip (as the public reference gives it).
fn download(f: &Hosted) -> Reply {
    let zip = f
        .store
        .lock()
        .ok()
        .and_then(|st| zip_one(&f.name, st.file.bytes()));
    match zip {
        Some(body) => {
            eprintln!("admin api: {:?} downloaded", f.name);
            Reply {
                status: 200,
                content_type: "application/zip",
                headers: vec![(
                    "Content-Disposition",
                    format!(
                        "attachment; filename=\"{}.zip\"",
                        f.name.replace(['"', '\r', '\n'], "")
                    ),
                )],
                body,
            }
        }
        None => reply(500, UNAVAILABLE, json!({})),
    }
}

/// `POST /databases/upload` (multipart: `uploadFile`, `uploadDest`,
/// `openOnServer`): the file is checked with BaseCraft's reader and
/// written into the database folder under its own name, never over an
/// existing file. It is hosted from the next start: files cannot be
/// added to a running server yet.
fn upload(cfg: &Config, req: &Req) -> Reply {
    let ct = req.header("Content-Type").unwrap_or_default();
    let Some((name, data)) = dataapi::form_part(ct, req.body, "uploadFile") else {
        return bad("uploadFile is missing");
    };
    if dataapi::form_part(ct, req.body, "EARKey").is_some() {
        return reply_text(
            501,
            UNAVAILABLE,
            "Encrypted files cannot be uploaded",
            json!({}),
        );
    }
    let dest = dataapi::form_part(ct, req.body, "uploadDest")
        .map(|(_, d)| String::from_utf8_lossy(d).trim().to_string())
        .unwrap_or_default();
    // The database folder only: empty, its name, or its full path.
    let dir = &cfg.host.dir;
    let given = dest.trim_end_matches(['/', '\\']);
    let here = given.is_empty()
        || given.eq_ignore_ascii_case("Databases")
        || folder(dir).trim_end_matches('/') == given
        || Path::new(given) == dir.as_path();
    if dir.as_os_str().is_empty() || !here {
        return bad("uploadDest must be the database folder");
    }
    let name = dataapi::safe_name(&name);
    if !name.to_ascii_lowercase().ends_with(".fmp12") || name.len() <= 6 {
        return bad("uploadFile must be a .fmp12 file");
    }
    if fmp12::File::from_bytes(data.to_vec()).is_err() {
        return bad("uploadFile is not a FileMaker file");
    }
    let to = dir.join(&name);
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&to)
        .and_then(|mut f| std::io::Write::write_all(&mut f, data));
    match written {
        Ok(()) => {
            eprintln!(
                "admin api: {name:?} uploaded ({} octets), hosted from the next start",
                data.len()
            );
            ok(json!({"database": {"filename": name, "id": "", "status": "CLOSED"}}))
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            conflict("A file of that name is in the database folder")
        }
        Err(e) => {
            eprintln!("admin api: upload {name:?}: {e}");
            let _ = std::fs::remove_file(&to);
            reply(500, UNAVAILABLE, json!({}))
        }
    }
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

/// The resource of a task as the API gives it: `ALL_DB`, or `SINGLE_DB`
/// with the file's path (`filewin:/…/Name.fmp12`).
fn resource(cfg: &Config, dbs: &[Json]) -> (&'static str, Option<String>) {
    let names: Vec<&str> = dbs.iter().filter_map(Json::as_str).collect();
    match names.as_slice() {
        [] => ("ALL_DB", None),
        [one] => {
            let name = cfg
                .host
                .by_name(one)
                .map_or_else(|| one.to_string(), |f| f.name.clone());
            (
                "SINGLE_DB",
                Some(format!("{}{name}", folder(&cfg.host.dir))),
            )
        }
        // A hand-written list of several files: not an API value.
        _ => ("DB_LIST", None),
    }
}

/// A file name from an API resource: the last part of a path.
fn resource_name(v: &Json) -> Option<String> {
    let r = v.as_str()?.trim();
    let name = r.rsplit(['/', '\\', ':']).next().unwrap_or(r);
    (!name.is_empty()).then(|| name.to_string())
}

/// A schedule of the file as the API shows it (public Claris
/// documentation); passwords are never shown.
fn api_schedule(cfg: &Config, s: &Json) -> Json {
    let time = |k: &str, d: &str| s[k].as_str().unwrap_or(d).to_string();
    let today = LocalTime::now();
    let date = s["start"].as_str().map_or_else(
        || format!("{:04}-{:02}-{:02}", today.year, today.month, today.day),
        str::to_string,
    );
    let start = format!("{date}T{}:00", time("at", "00:00"));
    let id = s["id"]
        .as_u64()
        .map_or_else(|| s["id"].to_string(), |n| n.to_string());
    let mut o = json!({
        "id": id,
        "name": s["name"],
        "enabled": s["enabled"].as_bool().unwrap_or(true),
        "status": "IDLE",
        "lastError": 0,
    });
    let mut timing = json!({"startTimeStamp": start});
    if let Some(e) = s["end"].as_str() {
        timing["endDate"] = json!(e);
    }
    if let Some(n) = s["every_minutes"].as_u64() {
        let (n, unit) = if n > 60 && n % 60 == 0 {
            (n / 60, "HOURS")
        } else {
            (n, "MINUTES")
        };
        timing["repeatTask"] = json!({"repeatFrequency": n, "repeatInterval": unit,
            "endTime": format!("{}:00", time("until", "23:59"))});
    }
    if s["once"].as_bool() == Some(true) {
        o["onceType"] = json!({"startTimeStamp": start});
    } else if let Some(d) = s["days"].as_array() {
        let days: Vec<String> = d
            .iter()
            .filter_map(|x| x.as_str())
            .map(|x| x.chars().take(3).collect::<String>().to_uppercase())
            .collect();
        timing["daysOfTheWeek"] = json!(days);
        o["weeklyType"] = timing;
    } else {
        timing["dailyDays"] = json!(s["every_days"].as_u64().unwrap_or(1).max(1));
        o["everyndaysType"] = timing;
    }
    let with_resource = |mut t: Json, x: &Json| {
        let dbs = x["databases"].as_array().cloned().unwrap_or_default();
        let (kind, path) = resource(cfg, &dbs);
        t["resourceType"] = json!(kind);
        if let Some(p) = path {
            t["resource"] = json!(p);
        }
        t
    };
    let b = &s["backup"];
    if b.is_object() {
        o["backupType"] = with_resource(
            json!({
                "maxBackups": b["keep"].as_u64().unwrap_or(0),
                "backupTarget": b["to"].as_str().unwrap_or(""),
                "clone": b["clone"].as_bool().unwrap_or(false),
                "verify": b["verify"].as_bool().unwrap_or(false),
            }),
            b,
        );
    }
    let x = &s["script"];
    if x.is_object() {
        o["filemakerScriptType"] = json!({
            "resource": x["database"],
            "fmScriptName": x["script"],
            "fmScriptAccount": x["account"],
            "fmScriptParam": x["parameter"].as_str().unwrap_or(""),
            "timeout": x["time_limit_minutes"].as_u64().unwrap_or(0),
            "autoAbort": x["abort"].as_bool().unwrap_or(false),
        });
    }
    let v = &s["verify"];
    if v.is_object() {
        o["verifyType"] = with_resource(json!({}), v);
    }
    let m = &s["message"];
    if m.is_object() {
        o["messageType"] = with_resource(json!({"messageText": m["text"]}), m);
    }
    let y = &s["system_script"];
    if y.is_object() {
        o["systemScriptType"] = json!({
            "osScript": y["script"],
            "osScriptParam": y["parameter"].as_str().unwrap_or(""),
            "timeout": y["time_limit_minutes"].as_u64().unwrap_or(0),
            "autoAbort": y["abort"].as_bool().unwrap_or(false),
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
        None => ok(json!({"schedules": list.map(|s| api_schedule(cfg, s)).collect::<Vec<_>>()})),
        Some(id) => match list.into_iter().find(|s| same_id(s, id)) {
            Some(s) => ok(json!({"schedule": api_schedule(cfg, s)})),
            None => reply(404, UNAVAILABLE, json!({})),
        },
    }
}

fn same_id(s: &Json, id: &str) -> bool {
    s["id"].as_u64().is_some_and(|n| id.parse() == Ok(n))
}

/// (`YYYY-MM-DD`, `HH:MM`) of a time stamp `YYYY-MM-DDTHH:MM:SS` (a space
/// is taken for the `T`).
fn stamp_parts(v: &Json) -> Option<(String, String)> {
    let t = v.as_str()?.trim();
    let (d, t) = t.split_once(['T', ' '])?;
    crate::schedule::epoch_day(d)?;
    Some((d.to_string(), hhmm(&json!(t))?))
}

/// `HH:MM` from a time `HH:MM[:SS]`.
fn hhmm(v: &Json) -> Option<String> {
    let t = v.as_str()?.trim();
    let mut p = t.split(':');
    let (h, m) = (
        p.next()?.parse::<u32>().ok()?,
        p.next()?.parse::<u32>().ok()?,
    );
    (h < 24 && m < 60).then(|| format!("{h:02}:{m:02}"))
}

/// Copies the API fields `map` (API name, file name) of `from` into the
/// file object `key` of `s`, and the resource (`resourceType`,
/// `resource`) into its `databases`.
fn merge(s: &mut Map<String, Json>, key: &str, from: &Json, map: &[(&str, &str)]) {
    let mut o = s
        .get(key)
        .and_then(Json::as_object)
        .cloned()
        .unwrap_or_default();
    for (api, file) in map {
        if !from[*api].is_null() {
            o.insert((*file).into(), from[*api].clone());
        }
    }
    match from["resourceType"].as_str() {
        Some("ALL_DB" | "DB_IN_FOLDER") => {
            o.remove("databases");
        }
        Some("SINGLE_DB") => {
            if let Some(n) = resource_name(&from["resource"]) {
                o.insert("databases".into(), json!([n]));
            }
        }
        _ => {}
    }
    s.insert(key.into(), Json::Object(o));
}

/// Applies the API fields of `b` onto the file's schedule object `s`.
fn apply(s: &mut Map<String, Json>, b: &Json) -> Result<(), String> {
    for k in ["name", "enabled"] {
        if !b[k].is_null() {
            s.insert(k.into(), b[k].clone());
        }
    }
    for kind in ["onceType", "weeklyType", "everyndaysType"] {
        let t = &b[kind];
        if !t.is_object() {
            continue;
        }
        if !t["startTimeStamp"].is_null() {
            let (d, at) = stamp_parts(&t["startTimeStamp"])
                .ok_or("startTimeStamp is not YYYY-MM-DDTHH:MM:SS")?;
            s.insert("start".into(), json!(d));
            s.insert("at".into(), json!(at));
        } else if kind == "onceType" && !s.contains_key("start") {
            return Err("onceType needs startTimeStamp".into());
        }
        for k in ["once", "days", "every_days", "every_minutes", "until"] {
            s.remove(k);
        }
        match kind {
            "onceType" => {
                s.insert("once".into(), json!(true));
                s.remove("end");
            }
            "weeklyType" => {
                let d = t["daysOfTheWeek"]
                    .as_array()
                    .filter(|d| !d.is_empty())
                    .ok_or("weeklyType needs daysOfTheWeek")?;
                s.insert("days".into(), json!(d));
            }
            _ => {
                if let Some(n) = t["dailyDays"].as_u64().filter(|n| *n > 1) {
                    s.insert("every_days".into(), json!(n));
                }
            }
        }
        match t["endDate"].as_str() {
            Some("") => {
                s.remove("end");
            }
            Some(e) => {
                s.insert("end".into(), json!(e));
            }
            None => {}
        }
        if let Json::Object(r) = &t["repeatTask"] {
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
    }
    let x = &b["backupType"];
    if x.is_object() {
        merge(
            s,
            "backup",
            x,
            &[
                ("maxBackups", "keep"),
                ("backupTarget", "to"),
                ("clone", "clone"),
                ("verify", "verify"),
            ],
        );
        if let Some(Json::Object(o)) = s.get_mut("backup")
            && o.get("to").is_some_and(|t| t == "")
        {
            o.remove("to");
        }
    }
    let x = &b["filemakerScriptType"];
    if x.is_object() {
        merge(
            s,
            "script",
            x,
            &[
                ("fmScriptName", "script"),
                ("fmScriptAccount", "account"),
                ("fmScriptPassword", "password"),
                ("fmScriptParam", "parameter"),
                ("timeout", "time_limit_minutes"),
                ("autoAbort", "abort"),
            ],
        );
        if let Some(n) = resource_name(&x["resource"])
            && let Some(Json::Object(o)) = s.get_mut("script")
        {
            o.insert("database".into(), json!(n));
        }
    }
    let x = &b["verifyType"];
    if x.is_object() {
        merge(s, "verify", x, &[]);
    }
    let x = &b["messageType"];
    if x.is_object() {
        merge(s, "message", x, &[("messageText", "text")]);
    }
    let x = &b["systemScriptType"];
    if x.is_object() {
        if !x["runOSScriptsAsUser"].is_null() {
            return Err("runOSScriptsAsUser is not supported".into());
        }
        merge(
            s,
            "system_script",
            x,
            &[
                ("osScript", "script"),
                ("osScriptParam", "parameter"),
                ("timeout", "time_limit_minutes"),
                ("autoAbort", "abort"),
            ],
        );
    }
    Ok(())
}

/// The API object a new schedule of `kind` needs, and its file key.
fn kind_key(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "backup" => "backupType",
        "filemakerscript" => "filemakerScriptType",
        "message" => "messageType",
        "systemscript" => "systemScriptType",
        "verify" => "verifyType",
        _ => return None,
    })
}

/// Creates (`id` None, `kind` one of [`kind_key`]'s), duplicates (`kind`
/// duplicate, `id` the source), edits, runs (`"status": "RUNNING"`) or
/// deletes (`kind` delete) a schedule, through the schedule file.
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
    let next = json!(
        1 + list
            .iter()
            .filter_map(|s| s["id"].as_u64())
            .max()
            .unwrap_or(0)
    );
    let new_id;
    match (id, at) {
        (Some(_), None) => return reply(404, UNAVAILABLE, json!({})),
        (Some(_), Some(i)) if kind == "delete" => {
            new_id = list.remove(i)["id"].clone();
        }
        (Some(_), Some(i)) if kind == "duplicate" => {
            let mut copy = list[i].clone();
            // ponytail: FileMaker Server's name for a copy to verify.
            copy["name"] = json!(format!("{} copy", copy["name"].as_str().unwrap_or("")));
            copy["id"] = next.clone();
            new_id = next;
            list.push(copy);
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
            let Some(needed) = kind_key(kind) else {
                return reply(404, UNAVAILABLE, json!({}));
            };
            if !b[needed].is_object() {
                return bad(&format!("{needed} is missing"));
            }
            new_id = next;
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
        .map(|s| api_schedule(cfg, s));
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
        None => ok(json!({"schedule": {"id": new_id.to_string()}})),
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
        // The shapes of the public Admin API reference.
        let b = json!({
            "name": "Nightly", "enabled": false,
            "weeklyType": {"daysOfTheWeek": ["MON", "FRI"], "startTimeStamp": "2026-12-04T02:30:00",
                "endDate": "2027-01-31",
                "repeatTask": {"repeatFrequency": 2, "repeatInterval": "HOURS", "endTime": "06:30:00"}},
            "backupType": {"resourceType": "SINGLE_DB", "resource": "filelinux:/opt/Databases/Test.fmp12",
                "maxBackups": 3, "verify": true, "backupTarget": ""},
        });
        assert!(apply(&mut s, &b).is_ok());
        let f = Json::Object(s);
        let file = json!({"schedules": [f.clone()]});
        assert_eq!(
            (&f["at"], &f["start"], &f["end"]),
            (&json!("02:30"), &json!("2026-12-04"), &json!("2027-01-31"))
        );
        assert_eq!(f["every_minutes"], 120);
        assert_eq!(f["until"], "06:30");
        assert_eq!(f["backup"]["keep"], 3);
        assert_eq!(f["backup"]["databases"], json!(["Test.fmp12"]));
        assert!(f["backup"].get("to").is_none());
        let text = file.to_string();
        let parsed = crate::schedule::parse(&text).unwrap_or_default();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].days, 0b100010);
        let cfg = Config::new("t".into(), Default::default());
        let back = api_schedule(&cfg, &file["schedules"][0]);
        let w = &back["weeklyType"];
        assert_eq!(w["daysOfTheWeek"], json!(["MON", "FRI"]));
        assert_eq!(w["startTimeStamp"], "2026-12-04T02:30:00");
        assert_eq!(w["repeatTask"]["repeatInterval"], "HOURS");
        assert_eq!(w["repeatTask"]["repeatFrequency"], 2);
        assert_eq!(back["backupType"]["maxBackups"], 3);
        assert_eq!(back["backupType"]["resourceType"], "SINGLE_DB");

        // Once, every N days, and the other kinds.
        let mut s = Map::new();
        let b = json!({"name": "Notice", "onceType": {"startTimeStamp": "2026-12-24 17:00:00"},
            "messageType": {"resourceType": "ALL_DB", "messageText": "Closing early"}});
        assert!(apply(&mut s, &b).is_ok());
        assert_eq!(
            (&s["once"], &s["message"]["text"]),
            (&json!(true), &json!("Closing early"))
        );
        let b =
            json!({"everyndaysType": {"startTimeStamp": "2026-12-01T08:00:00", "dailyDays": 3}});
        assert!(apply(&mut s, &b).is_ok());
        assert!(s.get("once").is_none());
        assert_eq!(s["every_days"], 3);
        let back = api_schedule(&cfg, &Json::Object(s.clone()));
        assert_eq!(back["everyndaysType"]["dailyDays"], 3);
        assert_eq!(back["messageType"]["messageText"], "Closing early");
        let b = json!({"systemScriptType": {"osScript": "x.sh",
            "runOSScriptsAsUser": {"osScriptAccount": "a", "osScriptPassword": "b"}}});
        assert!(apply(&mut s, &b).is_err());
        assert!(apply(&mut Map::new(), &json!({"onceType": {}})).is_err());
    }

    #[test]
    fn stored_zip() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        let z = zip_one("a.fmp12", b"hello").unwrap_or_default();
        assert_eq!(&z[..4], b"PK\x03\x04");
        assert_eq!(&z[z.len() - 22..z.len() - 18], b"PK\x05\x06");
        let at = 30 + "a.fmp12".len();
        assert_eq!(&z[at..at + 5], b"hello");
    }
}
