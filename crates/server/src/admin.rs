//! The FileMaker Admin API v2 (API-03, docs/admin/admin-api.md) on the
//! HTTPS port: `/fmi/admin/api/v2/…`, from the public Claris
//! documentation. The root administrator and administrator roles
//! (SEC-05), whose names and password hashes are in a file made by
//! `basecraft-server admin-password`; a Basic login gets a bearer token
//! that lapses after 15 minutes unused. Repeated failed logins lock a
//! name out (`lockout`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use serde_json::{Map, Value as Json, json};

use crate::dataapi::{self, Reply, Req};
use crate::hosting::{Action, FileState, Hosted};
use crate::logs::{INFO, WARNING, event};
use crate::schedule::{LocalTime, Start};
use crate::{Config, lock};

/// PBKDF2 rounds of a new administrator password hash.
pub const ROUNDS: u32 = 600_000;

const OK: u32 = 0;
const UNAVAILABLE: u32 = 3;
const BAD_LOGIN: u32 = 212;
const NO_FILE: u32 = 802;
const BAD_TOKEN: u32 = 952;
const BAD_PARAMETER: u32 = 960;
const NO_PRIVILEGE: u32 = 9;

/// The server administrators (SEC-05): the root administrator and the
/// administrator roles, each a name and a password hash, never a
/// password, kept in the file of `--admin`.
pub struct Account {
    path: PathBuf,
    /// The file's text as last read, and what it holds: the file is read
    /// again at each login, so that a change made beside the running
    /// server (`fmsadmin resetpw`, ADM-02) applies at once.
    admins: Mutex<(String, Admins)>,
}

#[derive(Clone)]
struct Admins {
    user: String,
    hash: String,
    roles: Vec<Role>,
}

/// An administrator role (public Claris documentation, Admin API
/// `/server/adminrole`): its own name and password, a home folder and
/// privileges.
#[derive(Clone, Debug, PartialEq)]
pub struct Role {
    pub id: u64,
    pub name: String,
    hash: String,
    /// Databases outside this folder are not shown to the role (empty:
    /// all).
    pub home: String,
    pub privileges: Vec<Privilege>,
    pub group: String,
}

/// A role's privileges; the API's `*_pri` flags and the names its role
/// list shows (`SCHEDULE_BACKUP` is documented, the others to verify).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Privilege {
    Database,
    Schedule,
    ScheduleBackup,
    ScheduleVerify,
    ScheduleScript,
    Log,
}

const PRIVILEGES: [(Privilege, &str, &str); 6] = [
    (Privilege::Database, "db_pri", "DATABASE"),
    (Privilege::Schedule, "sched_pri", "SCHEDULE"),
    (
        Privilege::ScheduleBackup,
        "sched_backup_pri",
        "SCHEDULE_BACKUP",
    ),
    (
        Privilege::ScheduleVerify,
        "sched_verify_pri",
        "SCHEDULE_VERIFY",
    ),
    (
        Privilege::ScheduleScript,
        "sched_script_pri",
        "SCHEDULE_SCRIPT",
    ),
    (Privilege::Log, "log_pri", "LOG"),
];

/// Who a token or a login stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    Root,
    Role(u64),
}

fn guard<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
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

fn rounds_of(stored: &str) -> Option<u32> {
    stored.split('$').nth(1)?.parse().ok()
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

fn is_hash(h: &str) -> bool {
    h.starts_with("pbkdf2-sha256$")
}

impl Role {
    fn from_json(j: &Json) -> Option<Role> {
        let names: Vec<&str> = j["privileges"]
            .as_array()
            .map(|a| a.iter().filter_map(Json::as_str).collect())
            .unwrap_or_default();
        Some(Role {
            id: j["id"].as_u64()?,
            name: j["name"].as_str().filter(|n| !n.is_empty())?.to_string(),
            hash: j["password"].as_str().filter(|h| is_hash(h))?.to_string(),
            home: j["homeFolder"].as_str().unwrap_or_default().to_string(),
            privileges: PRIVILEGES
                .iter()
                .filter(|(_, _, n)| names.contains(n))
                .map(|p| p.0)
                .collect(),
            group: j["xauthGroup"].as_str().unwrap_or_default().to_string(),
        })
    }

    /// As the API shows it: never the password.
    pub fn to_api(&self) -> Json {
        let privs: Vec<&str> = PRIVILEGES
            .iter()
            .filter(|p| self.privileges.contains(&p.0))
            .map(|p| p.2)
            .collect();
        json!({"id": self.id, "name": self.name, "homeFolder": self.home,
               "privileges": privs, "xauthGroup": self.group})
    }

    fn to_file(&self) -> Json {
        let mut j = self.to_api();
        j["password"] = json!(self.hash);
        j
    }

    /// `dir` is the role's home folder or a folder in it.
    fn holds(&self, dir: &Path) -> bool {
        let home = format!("{}/", self.home.trim_end_matches('/'));
        self.home.is_empty() || folder(dir).starts_with(&home)
    }

    pub fn has(&self, p: Privilege) -> bool {
        self.privileges.contains(&p)
    }
}

impl Admins {
    fn to_json(&self) -> Json {
        json!({"user": self.user, "password": self.hash,
               "roles": self.roles.iter().map(Role::to_file).collect::<Vec<_>>()})
    }
}

/// Writes `j` to `path` through a temporary file; returns the text
/// written.
fn write_atomic(path: &Path, j: &Json) -> Result<String, String> {
    let text = serde_json::to_string_pretty(j).map_err(|e| e.to_string())? + "\n";
    crate::certs::write_private(path, &text).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(text)
}

impl Account {
    /// Reads the administrator file: `{"user": …, "password": <hash>,
    /// "roles": [...]}`.
    pub fn load(path: &Path) -> Result<Account, String> {
        let t = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Account {
            path: path.to_path_buf(),
            admins: Mutex::new((t.clone(), Self::parse(path, &t)?)),
        })
    }

    fn parse(path: &Path, t: &str) -> Result<Admins, String> {
        let j: Json = serde_json::from_str(t).map_err(|e| format!("{}: {e}", path.display()))?;
        let roles: Option<Vec<Role>> = j["roles"].as_array().map_or(Some(Vec::new()), |a| {
            a.iter().map(Role::from_json).collect()
        });
        match (j["user"].as_str(), j["password"].as_str(), roles) {
            (Some(u), Some(h), Some(roles)) if !u.is_empty() && is_hash(h) => Ok(Admins {
                user: u.to_string(),
                hash: h.to_string(),
                roles,
            }),
            _ => Err(format!(
                "{}: needs \"user\" and a \"password\" hash made by `basecraft-server admin-password`; each role an id, a name and a password hash",
                path.display()
            )),
        }
    }

    /// Writes the root administrator of the file for `user` and
    /// `password`; the roles already in the file stay.
    pub fn save(path: &Path, user: &str, password: &str, rounds: u32) -> Result<(), String> {
        let mut j = std::fs::read_to_string(path)
            .ok()
            .and_then(|t| serde_json::from_str::<Json>(&t).ok())
            .filter(Json::is_object)
            .unwrap_or_else(|| json!({}));
        j["user"] = json!(user);
        j["password"] = json!(hash_password(password, rounds)?);
        write_atomic(path, &j).map(drop)
    }

    fn admins(&self) -> Admins {
        guard(&self.admins).1.clone()
    }

    /// Reads the file again if its text changed (a file that no longer
    /// reads is ignored, logged).
    fn refresh(&self) {
        let Ok(t) = std::fs::read_to_string(&self.path) else {
            return;
        };
        let mut g = guard(&self.admins);
        if g.0 != t {
            match Self::parse(&self.path, &t) {
                Ok(a) => *g = (t, a),
                Err(e) => eprintln!("admin: {e}"),
            }
        }
    }

    /// The root administrator's name.
    pub fn user(&self) -> String {
        self.admins().user
    }

    pub fn roles(&self) -> Vec<Role> {
        self.admins().roles
    }

    pub fn role(&self, id: u64) -> Option<Role> {
        self.admins().roles.into_iter().find(|r| r.id == id)
    }

    /// Who `user` and `password` sign in as, if anyone.
    pub fn check(&self, user: &str, password: &str) -> Option<Who> {
        self.refresh();
        let a = self.admins();
        // The root hash is computed whatever the name, so that a wrong
        // name takes as long as a wrong password.
        let root = verify(&a.hash, password);
        if root && user == a.user {
            return Some(Who::Root);
        }
        let r = a.roles.iter().find(|r| r.name == user)?;
        verify(&r.hash, password).then_some(Who::Role(r.id))
    }

    /// Applies `edit` to the file as it stands now (a change made beside
    /// the running server, such as `fmsadmin resetpw`, is kept) and
    /// writes it; nothing changes if it fails.
    fn edit(&self, edit: impl FnOnce(&mut Admins) -> Result<(), String>) -> Result<(), String> {
        self.refresh();
        let mut g = guard(&self.admins);
        let mut a = g.1.clone();
        edit(&mut a)?;
        *g = (write_atomic(&self.path, &a.to_json())?, a);
        Ok(())
    }

    /// The PBKDF2 rounds of the root administrator's hash.
    pub(crate) fn rounds(&self) -> u32 {
        rounds_of(&guard(&self.admins).1.hash).unwrap_or(ROUNDS)
    }
}

/// An Admin API login.
struct Session {
    last: Instant,
    who: Who,
    /// Requests being answered: the token does not lapse meanwhile (a
    /// close can wait longer than the idle time).
    busy: u32,
}

impl Session {
    fn live(&self, idle: Duration) -> bool {
        self.busy > 0 || self.last.elapsed() < idle
    }
}

/// A request being answered with a token; its idle time starts when this
/// is dropped.
pub(crate) struct InUse<'a> {
    state: &'a State,
    token: String,
}

impl Drop for InUse<'_> {
    fn drop(&mut self) {
        if let Some(s) = guard(&self.state.sessions).get_mut(&self.token) {
            s.busy -= 1;
            s.last = Instant::now();
        }
    }
}

/// Refused logins written to `Event.log` in a minute, at most: anybody
/// can cause them, and the log keeps a limited size.
const REFUSALS: u32 = 10;

/// Admin API sessions and the settings the API changes.
pub struct State {
    sessions: Mutex<HashMap<String, Session>>,
    /// Refused logins in `Event.log`: the minute's start, the lines
    /// written in it, and the refusals not written since the last line.
    refusals: Mutex<(Instant, u32, u64)>,
    /// Failed logins, by administrator name (SEC-05).
    pub lockout: crate::lockout::Lockout,
    /// A token unused this long lapses (public Claris documentation).
    pub idle: Duration,
    /// `PATCH /server/status` STOPPED: every file closed.
    pub stopped: AtomicBool,
    /// `PATCH /fmdapi/config`; saved in the settings (`dataAPI.enabled`).
    data_api_off: AtomicBool,
    /// One edit of the schedule file at a time.
    schedule_edit: Mutex<()>,
}

impl Default for State {
    fn default() -> Self {
        State {
            sessions: Mutex::default(),
            refusals: Mutex::new((Instant::now(), 0, 0)),
            lockout: crate::lockout::Lockout::default(),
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
        NO_PRIVILEGE => "Insufficient privileges",
        214 => "Too many login attempts",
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

/// An administrator event of `Event.log`; 0: FileMaker Server's number
/// is not known.
fn log(message: &str) {
    event(INFO, 0, message);
}

fn warn(message: &str) {
    event(WARNING, 0, message);
}

/// Answers a request under `/fmi/admin/` from `peer`. On this machine,
/// the one case, a login may travel without TLS.
pub fn handle(cfg: &Config, req: &Req, peer: Option<std::net::IpAddr>) -> Reply {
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
    if !req.tls && !peer.is_some_and(|p| p.is_loopback()) {
        return reply_text(403, UNAVAILABLE, "The Admin API needs HTTPS", json!({}));
    }
    match (req.method, rest) {
        ("POST", ["user", "auth"]) => return login(cfg, req, peer),
        ("DELETE", ["user", "auth", token]) => return logout(cfg, token),
        _ => {}
    }
    let (who, _in_use) = match session(cfg, req) {
        Ok(w) => w,
        Err(r) => return r,
    };
    let role = match who {
        Who::Root => None,
        Who::Role(id) => match cfg.admin.as_ref().and_then(|a| a.role(id)) {
            Some(r) => Some(r),
            // Deleted since the login.
            None => return reply(401, BAD_TOKEN, json!({})),
        },
    };
    if let Some(r) = &role
        && !allowed(cfg, r, req.method, rest)
    {
        warn(&format!(
            "Administrator role {:?} refused: {} {path:?}.",
            r.name, req.method
        ));
        return reply(403, NO_PRIVILEGE, json!({}));
    }
    let role = role.as_ref();
    let by = role.map_or_else(
        || "the root administrator".to_string(),
        |r| format!("administrator role {:?}", r.name),
    );
    // Multipart, not JSON.
    if let ("POST", ["databases", "upload"]) = (req.method, rest) {
        return upload(cfg, req, &by);
    }
    let empty = req.body.iter().all(u8::is_ascii_whitespace);
    let body = if req.method == "GET" || (req.method == "DELETE" && empty) {
        dataapi::query_params(query)
    } else if empty {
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
        ("PATCH", ["server", "config", "general"]) => {
            if body["useSchedules"] == true && cfg.scheduler.is_none() {
                conflict("No schedules: start with --schedules FILE or --backups DIR")
            } else {
                change(cfg, "general", &body)
            }
        }
        ("GET", ["server", "config", "security"]) => ok(security_settings(cfg)),
        ("PATCH", ["server", "config", "security"]) => {
            match body.as_object().map(|o| {
                o.keys()
                    .all(|k| k == "requireSecureDB" || k == "denyGuestAndAutoLogin")
            }) {
                Some(true) => match change(cfg, "security", &body) {
                    r if r.status == 200 => ok(security_settings(cfg)),
                    r => r,
                },
                _ => bad("only requireSecureDB and denyGuestAndAutoLogin can be set"),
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
        ("DELETE", ["server", "backup"]) => ok(json!({"cancelled": cfg.host.cancel_backup()})),
        ("POST", ["server", "verify"]) => verify_now(cfg, &body),
        ("GET", ["databases"]) => databases(cfg, role),
        ("PATCH", ["databases"]) => {
            let mut out = Vec::new();
            let until = match grace(&body) {
                Ok(g) => Instant::now() + g,
                Err(r) => return r,
            };
            for f in cfg.host.files.iter().filter(|f| visible(role, f)) {
                match act(cfg, f, &body, until) {
                    Ok(()) | Err((409, _)) => out.push(short_db(f)),
                    // An encrypted file without its password stays closed.
                    Err(_) if f.ear.is_some() => out.push(short_db(f)),
                    Err((_, m)) => return bad(m),
                }
            }
            ok(json!({"databases": out}))
        }
        ("PATCH", ["databases", id]) => match file(cfg, role, id) {
            Some(f) => match grace(&body).map(|g| act(cfg, f, &body, Instant::now() + g)) {
                Ok(Ok(())) => ok(json!({"database": short_db(f)})),
                Ok(Err((409, m))) => conflict(m),
                Ok(Err((_, m))) => bad(m),
                Err(r) => r,
            },
            None => reply(404, NO_FILE, json!({})),
        },
        ("GET", ["databases", id]) => match file(cfg, role, id) {
            Some(f) => download(f, &by),
            None => reply(404, NO_FILE, json!({})),
        },
        ("DELETE", ["databases", id]) => match file(cfg, role, id) {
            Some(f) => remove(f, &by),
            None => reply(404, NO_FILE, json!({})),
        },
        ("GET", ["clients"]) => clients(cfg, role),
        ("DELETE", ["clients", id]) => {
            let grace = match grace(&body) {
                Ok(g) => g,
                Err(r) => return r,
            };
            let msg = body["messageText"].as_str().unwrap_or_default();
            match id.parse::<u32>() {
                Ok(c) if known(cfg, role, c) && cfg.disconnect(c, grace) => {
                    // ponytail: the text is not shown in FileMaker Pro: how
                    // FileMaker Server sends it was not captured.
                    log(&format!(
                        "Client {c} disconnected by {by} in {} s, message {msg:?}.",
                        grace.as_secs()
                    ));
                    ok(json!({"client": {"id": id}}))
                }
                _ => reply(404, UNAVAILABLE, json!({})),
            }
        }
        ("POST", ["clients", id, "message"]) => message_client(cfg, role, id, &body),
        ("GET", ["server", "adminrole"]) => roles_reply(cfg),
        ("POST", ["server", "adminrole"]) => edit_role(cfg, None, &body),
        ("PATCH", ["server", "adminrole"]) => match body["id"].as_u64() {
            Some(id) => edit_role(cfg, Some(id), &body),
            None => bad("id is missing"),
        },
        ("DELETE", ["server", "adminrole"]) => delete_roles(cfg, &body),
        ("POST", ["server", "rootadmin"]) => root_admin(cfg, &body),
        (_, ["server", "certificate", op]) => certificate(cfg, req.method, op, &body),
        ("GET", ["schedules"]) => schedules(cfg, None),
        ("GET", ["schedules", id]) => schedules(cfg, Some(id)),
        ("POST", ["schedules"]) => {
            let source = dataapi::query_params(query)["source"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            edit_schedules(cfg, Some(&source), "duplicate", &body)
        }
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

fn settings_of(cfg: &Config, section: &str) -> Json {
    cfg.settings
        .lock()
        .map(|s| s.section(section))
        .unwrap_or_default()
}

/// The settings `GET` and `PATCH /server/config/security` show.
fn security_settings(cfg: &Config) -> Json {
    let s = settings_of(cfg, "security");
    json!({
        "requireSecureDB": s["requireSecureDB"],
        "denyGuestAndAutoLogin": s["denyGuestAndAutoLogin"],
    })
}

fn change(cfg: &Config, section: &str, body: &Json) -> Reply {
    match cfg.change_settings(section, body) {
        Ok(j) => ok(j),
        Err(e) => bad(&e),
    }
}

/// The hosted files named in `databases` (all when none), or the
/// 802 reply for the first one not hosted.
fn named(cfg: &Config, b: &Json) -> Result<Vec<String>, Reply> {
    let only: Vec<String> = b["databases"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    match only.iter().find(|n| cfg.host.by_name(n).is_none()) {
        Some(n) => Err(reply_text(
            404,
            NO_FILE,
            &format!("Database not found: {n}"),
            json!({}),
        )),
        None => Ok(only),
    }
}

/// `POST /server/verify` (basecraft-server's own, for `fmsadmin verify`):
/// the consistency check of every open or paused file, or of
/// `databases`, each read under its store lock while it stays open.
fn verify_now(cfg: &Config, b: &Json) -> Reply {
    let only = match named(cfg, b) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let checked: Vec<String> = cfg
        .host
        .files
        .iter()
        .filter(|f| f.state() != FileState::Closed && !removed(f))
        .filter(|f| {
            only.is_empty()
                || only
                    .iter()
                    .any(|o| cfg.host.by_name(o).is_some_and(|h| h.id == f.id))
        })
        .map(|f| f.name.clone())
        .collect();
    let failed = crate::schedule::verify_files(&cfg.host, &only);
    ok(json!({"databases": checked, "failed": failed}))
}

/// `POST /server/backup` (basecraft-server's own, for `fmsadmin backup`;
/// not in FileMaker Server's Admin API): an on-demand backup of every
/// hosted file, or of `databases`, with `keep`, `clone` and `verify`,
/// into the default backup folder or `folder` (an absolute path).
fn backup(cfg: &Config, b: &Json) -> Reply {
    let Some(s) = &cfg.scheduler else {
        return conflict("No backup folder: start with --backups DIR");
    };
    let only = match named(cfg, b) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let to = b["folder"]
        .as_str()
        .filter(|f| !f.trim().is_empty())
        .map(crate::schedule::disk_path);
    if to.as_ref().is_some_and(|t| !t.is_absolute()) {
        return bad("folder must be an absolute path");
    }
    let opts = crate::backup::Options {
        keep: b["keep"].as_u64().unwrap_or(0) as usize,
        verify: b["verify"].as_bool().unwrap_or(false),
        clone: b["clone"].as_bool().unwrap_or(false),
    };
    match s.backup_now(&only, opts, to.as_deref()) {
        Ok(r) => ok(json!({
            "folder": r.dir.display().to_string(),
            "databases": r.files,
            "failed": r.failed,
        })),
        Err(e) => conflict(&e),
    }
}

fn login(cfg: &Config, req: &Req, peer: Option<std::net::IpAddr>) -> Reply {
    let Some((user, password)) = dataapi::basic(req) else {
        return reply(401, BAD_LOGIN, json!({}));
    };
    // As logged: escaped (no control character), cut, never the password.
    let who = format!(
        "\"{}\" from [{}]",
        user.escape_debug().take(100).collect::<String>(),
        peer.map(|p| p.to_string()).unwrap_or_default()
    );
    // Repeated failures lock the name out (SEC-05); a locked name's
    // password is not checked.
    let lk = crate::lockout::Lockout::key("admin api", &user);
    if cfg.admin_api.lockout.locked(&lk) {
        refused(cfg, None);
        return reply(401, crate::lockout::LOCKED.into(), json!({}));
    }
    let Some(admin) = cfg.admin.as_ref().and_then(|a| a.check(&user, &password)) else {
        let locks = match cfg.admin_api.lockout.failed(&lk) {
            true => ", locked out after repeated failures",
            false => "",
        };
        refused(
            cfg,
            Some(&format!("Administrator login refused: {who}{locks}.")),
        );
        return reply(401, BAD_LOGIN, json!({}));
    };
    cfg.admin_api.lockout.succeeded(&lk);
    let Ok(token) = dataapi::random_token() else {
        return reply(500, UNAVAILABLE, json!({}));
    };
    if let Ok(mut s) = cfg.admin_api.sessions.lock() {
        let idle = cfg.admin_api.idle;
        s.retain(|_, t| t.live(idle));
        s.insert(
            token.clone(),
            Session {
                last: Instant::now(),
                who: admin,
                busy: 0,
            },
        );
    }
    log(&format!("Administrator login: {who}."));
    ok(json!({"token": token}))
}

/// A refused login: `line` goes to `Event.log`, up to [`REFUSALS`] a
/// minute. The others, and those on a locked name (`None`), are counted,
/// and the next line written tells how many.
fn refused(cfg: &Config, line: Option<&str>) {
    let mut g = guard(&cfg.admin_api.refusals);
    if g.0.elapsed() >= Duration::from_secs(60) {
        (g.0, g.1) = (Instant::now(), 0);
    }
    match line {
        Some(l) if g.1 < REFUSALS => {
            g.1 += 1;
            match std::mem::take(&mut g.2) {
                0 => warn(l),
                n => warn(&format!("{l} {n} other refused logins before it.")),
            }
        }
        _ => g.2 += 1,
    }
}

fn logout(cfg: &Config, token: &str) -> Reply {
    let gone = cfg
        .admin_api
        .sessions
        .lock()
        .ok()
        .and_then(|mut s| s.remove(token))
        .is_some_and(|t| t.live(cfg.admin_api.idle));
    if gone {
        eprintln!("admin api: token {} logged out", dataapi::short(token));
        ok(json!({}))
    } else {
        reply(401, BAD_TOKEN, json!({}))
    }
}

/// Who the request's bearer token is, if it is live; its idle time starts
/// again when the request ends.
pub(crate) fn session<'a>(cfg: &'a Config, req: &Req) -> Result<(Who, InUse<'a>), Reply> {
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
        Some(t) if t.live(cfg.admin_api.idle) => {
            t.busy += 1;
            let in_use = InUse {
                state: &cfg.admin_api,
                token: token.to_string(),
            };
            Ok((t.who, in_use))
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

/// `graceTime`, in whole seconds, as a number or text; none when absent
/// or null. Anything else is refused: taken as none, it would cut the
/// clients off at once.
fn grace(b: &Json) -> Result<Duration, Reply> {
    let s = match &b["graceTime"] {
        Json::Null => Some(0.0),
        Json::String(s) => s.trim().parse::<f64>().ok(),
        g => g.as_f64(),
    };
    match s {
        // A day at most: an Instant is computed from it.
        Some(s) if s >= 0.0 && s.fract() == 0.0 => Ok(Duration::from_secs(s.min(86_400.0) as u64)),
        _ => Err(bad("graceTime must be a whole number of seconds")),
    }
}

/// Waits until no client has one of `files` open, at most until `until`:
/// never on a session that is busy, since a script it runs ends only when
/// the file is closed, after this.
fn drain(cfg: &Config, files: &[&Hosted], until: Instant) {
    loop {
        let left = until.saturating_duration_since(Instant::now());
        let open = |f: &&Hosted| f.state() != FileState::Closed && clients_of(cfg, f.id) > 0;
        if left.is_zero() || !files.iter().any(open) {
            return;
        }
        std::thread::sleep(left.min(Duration::from_millis(100)));
    }
}

/// STOPPED closes every file (their clients are disconnected, after
/// `graceTime` if they stay that long); RUNNING
/// opens every file that was not removed.
fn set_server_status(cfg: &Config, body: &Json) -> Reply {
    let stop = match body["status"].as_str() {
        Some("STOPPED") => true,
        Some("RUNNING") => false,
        _ => return bad("status must be RUNNING or STOPPED"),
    };
    let grace = match grace(body) {
        Ok(g) => g,
        Err(r) => return r,
    };
    if stop {
        if let Some(m) = body["messageText"].as_str() {
            log(&format!("Stopping the Database Server, message {m:?}."));
        }
        let files: Vec<&Hosted> = cfg.host.files.iter().collect();
        drain(cfg, &files, Instant::now() + grace);
        stop_server(cfg);
    } else {
        cfg.admin_api.stopped.store(false, Ordering::Relaxed);
        for f in cfg.host.files.iter().filter(|f| !removed(f)) {
            if f.state() == FileState::Closed {
                // Encrypted files without a saved password stay closed.
                let _ = open(cfg, f, None, None);
            }
        }
        event(INFO, 486, "Database Server started.");
    }
    eprintln!("admin api: server {}", server_status(cfg));
    ok(json!({"status": server_status(cfg)}))
}

fn removed(f: &Hosted) -> bool {
    f.removed.load(Ordering::Relaxed)
}

/// Stops the database server (ADM-03 stop events): 488, every file
/// closed (140, then its close events) and its clients disconnected,
/// 490. The process goes on (the Admin API and the console stay).
pub fn stop_server(cfg: &Config) {
    cfg.admin_api.stopped.store(true, Ordering::Relaxed);
    event(INFO, 488, "Stopping Database Server...");
    for f in cfg.host.files.iter().filter(|f| !removed(f)) {
        if f.state() != FileState::Closed {
            event(INFO, 140, &format!("Closing database \"{}\"...", f.name));
            close(cfg, f);
        }
    }
    event(INFO, 490, "Database Server stopped.");
}

fn file<'a>(cfg: &'a Config, role: Option<&Role>, id: &str) -> Option<&'a Hosted> {
    shown(cfg, role, id.parse().ok()?)
}

/// Not removed, and inside the role's home folder (SEC-05).
fn visible(role: Option<&Role>, f: &Hosted) -> bool {
    !removed(f) && role.is_none_or(|r| r.holds(&f.dir))
}

/// File `id`, if the role sees it.
fn shown<'a>(cfg: &'a Config, role: Option<&Role>, id: u32) -> Option<&'a Hosted> {
    cfg.host.by_id(id).filter(|f| visible(role, f))
}

/// Whether the role sees a client with `files` open: one with a home
/// folder only sees the clients of its files.
fn sees<T>(cfg: &Config, role: Option<&Role>, files: &[(u32, T)]) -> bool {
    role.is_none_or(|r| r.home.is_empty())
        || files.iter().any(|(f, _)| shown(cfg, role, *f).is_some())
}

/// Client `id` is connected, and the role sees it.
fn known(cfg: &Config, role: Option<&Role>, id: u32) -> bool {
    cfg.sessions()
        .iter()
        .any(|(c, s)| *c == id && sees(cfg, role, &lock(s).files()))
}

/// What a role may call (SEC-05): reads, except the role list; database
/// and client actions with the database privilege; schedule changes
/// with the schedule privilege, or the one for the schedule's kind. The
/// rest (server status, settings, roles, certificates) is the root
/// administrator's.
fn allowed(cfg: &Config, r: &Role, method: &str, rest: &[&str]) -> bool {
    use Privilege::*;
    match (method, rest) {
        (_, ["server", "adminrole" | "rootadmin", ..]) => false,
        (_, ["server", "certificate", ..]) => false,
        // Uploads land in the database folder: only a role whose home
        // folder holds it.
        ("POST", ["databases", "upload"]) => r.has(Database) && r.holds(&cfg.host.dir),
        // A download hands over the whole file.
        ("GET", ["databases", _]) => r.has(Database),
        ("GET", _) => true,
        (_, ["databases", ..] | ["clients", ..]) => r.has(Database),
        _ if r.has(Schedule) => matches!(rest, ["schedules", ..]),
        ("POST", ["schedules", "backup"]) => r.has(ScheduleBackup),
        // A sequence runs system programs, as a system script does: the
        // full schedule privilege only.
        ("POST", ["schedules", "filemakerscript"]) => r.has(ScheduleScript),
        ("PATCH" | "DELETE", ["schedules", id]) => match schedule_kind(cfg, id) {
            Some("backup") => r.has(ScheduleBackup),
            Some("script") => r.has(ScheduleScript),
            _ => false,
        },
        _ => false,
    }
}

/// `backup` or `script` (a FileMaker script alone; a sequence also runs
/// system programs): the kind of schedule `id` in the schedule file.
fn schedule_kind(cfg: &Config, id: &str) -> Option<&'static str> {
    let path = schedule_file(cfg).ok()?;
    let _one = cfg.admin_api.schedule_edit.lock();
    let j = read_file(path).ok()?;
    let s = j["schedules"].as_array()?.iter().find(|s| same_id(s, id))?;
    if s["backup"].is_object() {
        Some("backup")
    } else if s["script"].is_object() {
        Some("script")
    } else {
        None
    }
}

fn roles_reply(cfg: &Config) -> Reply {
    let roles = cfg.admin.as_ref().map(Account::roles).unwrap_or_default();
    ok(json!(roles.iter().map(Role::to_api).collect::<Vec<_>>()))
}

/// The shortest password a new administrator password may have.
const MIN_PASSWORD: usize = 8;

/// `POST` (`id` None) or `PATCH /server/adminrole`.
fn edit_role(cfg: &Config, id: Option<u64>, b: &Json) -> Reply {
    let Some(acct) = cfg.admin.as_ref() else {
        return reply(500, UNAVAILABLE, json!({}));
    };
    if id.is_none() {
        for k in ["name", "password", "homeFolder"] {
            if !b[k].is_string() {
                return bad(&format!("{k} is missing"));
            }
        }
    }
    let hash = match b["password"].as_str() {
        Some(p) if p.chars().count() < MIN_PASSWORD => {
            return bad("The password needs at least 8 characters");
        }
        Some(p) => match hash_password(p, acct.rounds()) {
            Ok(h) => Some(h),
            Err(_) => return reply(500, UNAVAILABLE, json!({})),
        },
        None => None,
    };
    let r = acct.edit(|a| {
        let i = match id {
            Some(id) => a
                .roles
                .iter()
                .position(|r| r.id == id)
                .ok_or("No such administrator role")?,
            None => {
                let id = 1 + a.roles.iter().map(|r| r.id).max().unwrap_or(0);
                a.roles.push(Role {
                    id,
                    name: String::new(),
                    hash: String::new(),
                    home: String::new(),
                    privileges: Vec::new(),
                    group: String::new(),
                });
                a.roles.len() - 1
            }
        };
        let others: Vec<String> = std::iter::once(a.user.clone())
            .chain(
                a.roles
                    .iter()
                    .enumerate()
                    .filter(|(j, _)| *j != i)
                    .map(|(_, r)| r.name.clone()),
            )
            .collect();
        let r = &mut a.roles[i];
        if let Some(n) = b["name"].as_str() {
            if n.is_empty() || others.iter().any(|o| o.eq_ignore_ascii_case(n)) {
                return Err("The name is empty or already used".into());
            }
            r.name = n.to_string();
        }
        if let Some(h) = hash {
            r.hash = h;
        }
        if let Some(h) = b["homeFolder"].as_str() {
            r.home = h.to_string();
        }
        if let Some(g) = b["xauthGroup"].as_str() {
            r.group = g.to_string();
        }
        for (p, flag, _) in PRIVILEGES {
            match b[flag].as_bool() {
                Some(true) if !r.has(p) => r.privileges.push(p),
                Some(false) => r.privileges.retain(|x| *x != p),
                _ => {}
            }
        }
        Ok(())
    });
    match r {
        Ok(()) => {
            log(&format!(
                "Administrator role {} {}.",
                id.map_or_else(|| b["name"].to_string(), |id| id.to_string()),
                if id.is_some() { "changed" } else { "created" }
            ));
            roles_reply(cfg)
        }
        Err(e) => bad(&e),
    }
}

fn delete_roles(cfg: &Config, b: &Json) -> Reply {
    let Some(acct) = cfg.admin.as_ref() else {
        return reply(500, UNAVAILABLE, json!({}));
    };
    let list = |k: &str| b[k].as_array().cloned().unwrap_or_default();
    let (names, ids) = (list("names"), list("ids"));
    let r = acct.edit(|a| {
        let before = a.roles.len();
        a.roles.retain(|r| {
            !names.iter().any(|n| n.as_str() == Some(&r.name))
                && !ids.iter().any(|i| i.as_u64() == Some(r.id))
        });
        if a.roles.len() == before {
            return Err("No such administrator role".into());
        }
        Ok(())
    });
    match r {
        Ok(()) => {
            log(&format!(
                "Administrator roles deleted: names {}, ids {}.",
                json!(names),
                json!(ids)
            ));
            roles_reply(cfg)
        }
        Err(e) => reply_text(404, UNAVAILABLE, &e, json!({})),
    }
}

/// `POST /server/rootadmin`: a new name and password for the root
/// administrator, given the current ones. The reply never carries the
/// password.
fn root_admin(cfg: &Config, b: &Json) -> Reply {
    let Some(acct) = cfg.admin.as_ref() else {
        return reply(500, UNAVAILABLE, json!({}));
    };
    let s = |k: &str| b[k].as_str().unwrap_or_default().to_string();
    let (user, pw) = (s("newUsername"), s("newPassword"));
    if user.is_empty() || pw.chars().count() < MIN_PASSWORD {
        return bad("newUsername and a newPassword of at least 8 characters are needed");
    }
    if acct.check(&s("currentUsername"), &s("currentPassword")) != Some(Who::Root) {
        return reply(401, BAD_LOGIN, json!({}));
    }
    let Ok(hash) = hash_password(&pw, acct.rounds()) else {
        return reply(500, UNAVAILABLE, json!({}));
    };
    let r = acct.edit(|a| {
        if a.roles.iter().any(|r| r.name.eq_ignore_ascii_case(&user)) {
            return Err("The name is used by an administrator role".into());
        }
        a.user = user.clone();
        a.hash = hash;
        Ok(())
    });
    match r {
        Ok(()) => {
            log(&format!("Root administrator changed to {user:?}."));
            ok(json!({"newUsername": user}))
        }
        Err(e) => bad(&e),
    }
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

/// Clients with file `id` open. A session that is busy (it may run a
/// script for long) is counted without waiting for it.
// ponytail: counted for every file, those it does not have open included;
// keep each session's files outside its lock if the count must be exact.
fn clients_of(cfg: &Config, id: u32) -> usize {
    cfg.sessions()
        .iter()
        .filter(|(_, s)| crate::try_lock(s).is_none_or(|s| s.has_open(id)))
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

fn databases(cfg: &Config, role: Option<&Role>) -> Reply {
    let files: Vec<&Hosted> = cfg.host.files.iter().filter(|f| visible(role, f)).collect();
    let list: Vec<Json> = files
        .iter()
        .map(|f| {
            let ext: Vec<String> = f
                .lock_store()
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
                "folder": folder(&f.dir),
                "size": std::fs::metadata(f.dir.join(&f.name)).map_or(0, |m| m.len()),
                "status": status_name(f),
                "clients": clients_of(cfg, f.id),
                "enabledExtPrivileges": ext,
                "isEncrypted": f.ear.is_some(),
                "hasSavedDecryptKey": f.ear.is_some() && saved_key(cfg, f).is_some(),
                "decryptHint": f.ear.as_ref().map_or("", |e| e.hint.as_str()),
            })
        })
        .collect();
    let open = files
        .iter()
        .filter(|f| f.state() != FileState::Closed)
        .count();
    ok(json!({"databases": list, "totalDBCount": files.len(), "openDBCount": open}))
}

/// Closes `f` and ends the sessions that have it open. An encrypted
/// file without a saved password forgets its decrypted copy (SEC-04).
pub(crate) fn close(cfg: &Config, f: &Hosted) -> bool {
    if f.act(Action::Close).is_none() {
        return false;
    }
    let n = cfg.disconnect_file(f.id);
    if f.ear.is_some() && saved_key(cfg, f).is_none() {
        f.forget_key();
    }
    eprintln!("admin api: {:?} closed, {n} client(s) disconnected", f.name);
    true
}

/// The encryption password saved for `f` in the key file (SEC-04).
fn saved_key(cfg: &Config, f: &Hosted) -> Option<String> {
    crate::hosting::keys::get(cfg.host.ear_keys.as_deref()?, &f.name)
}

/// Opens a closed file; an encrypted one with `key`, else its saved
/// password (SEC-04). `save`: keep `key` in the key file, or clear it.
fn open(
    cfg: &Config,
    f: &Hosted,
    key: Option<&str>,
    save: Option<bool>,
) -> Result<(), (u16, &'static str)> {
    let wrong = (409, "Not possible in the database's current state");
    if f.ear.is_some() && f.state() == FileState::Closed {
        let pw = key.map(str::to_string).or_else(|| saved_key(cfg, f));
        match pw {
            Some(pw) => f.unlock(&pw).map_err(|_| {
                warn(&format!(
                    "Database {:?}: wrong encryption password.",
                    f.name
                ));
                (400, "The encryption password is wrong")
            })?,
            None if f.needs_key() => {
                return Err((400, "The database is encrypted: give its password in key"));
            }
            None => {}
        }
        if let (Some(k), Some(file)) = (save, cfg.host.ear_keys.as_deref()) {
            let pw = if k { key } else { None };
            if k && pw.is_none() {
                return Err((400, "saveKey needs key"));
            }
            crate::hosting::keys::set(file, &f.name, pw).map_err(|e| {
                eprintln!("admin api: key file: {e}");
                (500, "The key file could not be written")
            })?;
            log(&format!(
                "Database {:?}: encryption password {}.",
                f.name,
                if k { "saved" } else { "cleared" }
            ));
        } else if save == Some(true) {
            return Err((400, "No key file: start with --ear-keys FILE"));
        }
    }
    cfg.host.open_file(f).map(|_| ()).ok_or(wrong)
}

/// `PATCH /databases[/{id}]`: `status` OPENED, PAUSED, RESUMED, CLOSED or
/// FLUSHED. Err((409, …)) when the file's state does not allow it.
/// `until`: how long CLOSED leaves its clients to close it themselves.
fn act(cfg: &Config, f: &Hosted, body: &Json, until: Instant) -> Result<(), (u16, &'static str)> {
    let wrong = (409, "Not possible in the database's current state");
    let done = match body["status"].as_str() {
        Some("OPENED") if cfg.admin_api.stopped.load(Ordering::Relaxed) => return Err(wrong),
        Some("OPENED") => {
            return open(cfg, f, body["key"].as_str(), body["saveKey"].as_bool());
        }
        Some("PAUSED") => f.act(Action::Pause).is_some(),
        Some("RESUMED") => f.act(Action::Resume).is_some(),
        Some("CLOSED") => {
            if let Some(m) = body["messageText"].as_str() {
                log(&format!("Closing database {:?}, message {m:?}.", f.name));
            }
            drain(cfg, &[f], until);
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
fn remove(f: &Hosted, by: &str) -> Reply {
    if f.state() != FileState::Closed {
        return conflict("Close the database first");
    }
    let dir = &f.dir;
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
            log(&format!(
                "Database {:?} removed by {by} to {}.",
                f.name,
                to.display()
            ));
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

fn clients(cfg: &Config, role: Option<&Role>) -> Reply {
    let list: Vec<Json> = cfg
        .sessions()
        .iter()
        .filter_map(|(id, s)| {
            let s = lock(s);
            let open = s.files();
            if !sees(cfg, role, &open) {
                return None;
            }
            let files: Vec<Json> = open
                .into_iter()
                .filter(|(fid, _)| role.is_none() || shown(cfg, role, *fid).is_some())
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
            Some(json!({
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
            }))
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

/// `POST /clients/{id}/message`: logged. How FileMaker Server shows a
/// message in FileMaker Pro was not captured, so it is not sent.
fn message_client(cfg: &Config, role: Option<&Role>, id: &str, b: &Json) -> Reply {
    let text = b["messageText"].as_str().unwrap_or_default();
    if text.trim().is_empty() || text.chars().count() > 200 {
        return bad("messageText needs 1 to 200 characters");
    }
    if !id.parse().is_ok_and(|c| known(cfg, role, c)) {
        return reply(404, UNAVAILABLE, json!({}));
    }
    // ponytail: logged only; deliver once the back-channel message is captured.
    log(&format!(
        "Message for client {id}: {text:?} (not shown in FileMaker Pro)."
    ));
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
/// store lock, in a zip (as the public reference gives it). An encrypted
/// file goes out as it is on disk, encrypted (SEC-04): the store holds it
/// decrypted, or a stand-in while its password is not given.
fn download(f: &Hosted, by: &str) -> Reply {
    let zip = f.lock_store().ok().and_then(|st| match &f.ear {
        Some(_) => zip_one(&f.name, &std::fs::read(&st.path).ok()?),
        None => zip_one(&f.name, st.file.bytes()),
    });
    match zip {
        Some(body) => {
            log(&format!("Database {:?} downloaded by {by}.", f.name));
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
/// existing file. The running server hosts it at once, closed, or open
/// with `openOnServer` true.
fn upload(cfg: &Config, req: &Req, by: &str) -> Reply {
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
    // Any folder, any case: else the rescan skips the new file and the
    // reply names the hosted one.
    if cfg.host.by_name(&name).is_some() {
        return conflict("A file of that name is hosted");
    }
    let to = dir.join(&name);
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&to)
        .and_then(|mut f| std::io::Write::write_all(&mut f, data));
    let open_now = dataapi::form_part(ct, req.body, "openOnServer").is_some_and(|(_, v)| {
        String::from_utf8_lossy(v)
            .trim()
            .eq_ignore_ascii_case("true")
    });
    match written {
        Ok(()) => {
            log(&format!(
                "Database {name:?} uploaded by {by} ({} octets).",
                data.len()
            ));
            // Hosted like a file dropped into the folder: listed closed.
            cfg.host.rescan();
            let Some(f) = cfg.host.by_name(&name) else {
                return ok(json!({"database": {"filename": name, "id": "", "status": "CLOSED"}}));
            };
            // As an administrator's open: maxFiles and the password rule apply.
            if open_now && open(cfg, f, None, None).is_err() {
                eprintln!("admin api: {name:?} not opened");
            }
            ok(
                json!({"database": {"filename": f.name, "id": f.id.to_string(), "status": status_name(f)}}),
            )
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
    let name = s["name"].as_str().unwrap_or_default();
    let sched = cfg.scheduler.as_ref();
    let runs = sched.map(|x| x.runs(name)).unwrap_or_default();
    let mut o = json!({
        "id": id,
        "name": s["name"],
        "enabled": s["enabled"].as_bool().unwrap_or(true),
        "status": if runs.running { "RUNNING" } else { "IDLE" },
        // FileMaker's "Unknown error" for any failure: Event.log says why.
        "lastError": if runs.last.is_some_and(|(_, ok)| !ok) { -1 } else { 0 },
    });
    if let Some((t, _)) = runs.last {
        o["lastRun"] = json!(stamp(t).replace(' ', "T"));
    }
    let next = sched
        .filter(|x| !x.paused.load(Ordering::Relaxed))
        .and_then(|x| x.named(name)?.next_run(&today));
    if let Some(n) = next {
        o["nextRun"] = json!(format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:00",
            n.year,
            n.month,
            n.day,
            n.minute / 60,
            n.minute % 60
        ));
    }
    if let Some(l) = s["send_email"].as_array().filter(|l| !l.is_empty()) {
        let l: Vec<&str> = l.iter().filter_map(Json::as_str).collect();
        o["sendEmail"] = json!(l.join(","));
    }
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
    let q = &s["sequence"];
    if q.is_object() {
        o["scriptSequenceType"] = json!({
            "resource": q["database"],
            "fmScriptName": q["script"],
            "fmScriptAccount": q["account"],
            "fmScriptParam": q["parameter"].as_str().unwrap_or(""),
            "osScript": q["pre_script"].as_str().unwrap_or(""),
            "osScriptParam": q["pre_parameter"].as_str().unwrap_or(""),
            "osScript2": q["post_script"].as_str().unwrap_or(""),
            "osScriptParam2": q["post_parameter"].as_str().unwrap_or(""),
            "timeout": q["time_limit_minutes"].as_u64().unwrap_or(0),
            "autoAbort": q["abort"].as_bool().unwrap_or(false),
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
    // E-mail notification addresses (HOST-03): text separated by commas.
    match &b["sendEmail"] {
        Json::Null => {}
        Json::String(t) if t.trim().is_empty() => {
            s.remove("send_email");
        }
        Json::String(t) => {
            s.insert("send_email".into(), json!(crate::mail::addresses(t)));
        }
        Json::Array(l) => {
            s.insert("send_email".into(), Json::Array(l.clone()));
        }
        _ => return Err("sendEmail is a list of e-mail addresses".into()),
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
                Some("HOURS") => n.saturating_mul(60),
                Some("MINUTES") | None => n,
                Some(_) => return Err("repeatInterval is MINUTES or HOURS".into()),
            };
            s.insert("every_minutes".into(), json!(n));
            if let Some(t) = r.get("endTime").filter(|t| !t.is_null()) {
                let t = hhmm(t).ok_or("endTime is not HH:MM:SS")?;
                // It would never run.
                if s.get("at").and_then(hhmm).is_some_and(|at| t < at) {
                    return Err("endTime is before the time of startTimeStamp".into());
                }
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
            && let Some(t) = x["backupTarget"].as_str()
        {
            if t.trim().is_empty() {
                o.remove("to");
            } else {
                let p = crate::schedule::disk_path(t);
                if !p.is_absolute() {
                    return Err("backupTarget must be an absolute path".into());
                }
                o.insert("to".into(), json!(p.display().to_string()));
            }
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
    let x = &b["scriptSequenceType"];
    if x.is_object() {
        if !x["runOSScriptsAsUser"].is_null() {
            return Err("runOSScriptsAsUser is not supported".into());
        }
        merge(
            s,
            "sequence",
            x,
            &[
                ("fmScriptName", "script"),
                ("fmScriptAccount", "account"),
                ("fmScriptPassword", "password"),
                ("fmScriptParam", "parameter"),
                ("osScriptParam", "pre_parameter"),
                ("osScriptParam2", "post_parameter"),
                ("timeout", "time_limit_minutes"),
                ("autoAbort", "abort"),
            ],
        );
        if let Some(Json::Object(o)) = s.get_mut("sequence") {
            o.remove("databases");
            if let Some(n) = resource_name(&x["resource"]) {
                o.insert("database".into(), json!(n));
            }
            // A full path in FileMaker Server: the scripts folder's file.
            for (api, file) in [("osScript", "pre_script"), ("osScript2", "post_script")] {
                match &x[api] {
                    Json::Null => {}
                    v => {
                        o.insert(file.into(), json!(resource_name(v).unwrap_or_default()));
                    }
                }
            }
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
        "scriptsequence" => "scriptSequenceType",
        "message" => "messageType",
        "systemscript" => "systemScriptType",
        "verify" => "verifyType",
        _ => return None,
    })
}

/// How long a schedule started by hand is waited for, to tell its failure
/// in the reply; it goes on by itself after that.
const RUN_WAIT: Duration = Duration::from_secs(10);

/// Creates (`id` None, `kind` one of [`kind_key`]'s), duplicates (`kind`
/// duplicate, `id` the source), edits, starts (`"status": "RUNNING"`) or
/// deletes (`kind` delete) a schedule, through the schedule file.
fn edit_schedules(cfg: &Config, id: Option<&str>, kind: &str, b: &Json) -> Reply {
    let path = match schedule_file(cfg) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let one = cfg.admin_api.schedule_edit.lock();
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
    // What the scheduler would refuse is refused here, before writing: only
    // the schedule asked for, a wrong one elsewhere in the file is left.
    let all = j["schedules"].as_array().into_iter().flatten();
    if let Some(s) = all.clone().find(|s| s["id"] == new_id) {
        if let Err(e) = crate::schedule::parse(&json!({"schedules": [s]}).to_string()) {
            return bad(&e);
        }
        if all.filter(|o| o["name"] == s["name"]).count() > 1 {
            return bad(&format!("two schedules are named {}", s["name"]));
        }
    }
    // It may hold passwords of script accounts.
    if crate::certs::write_private(path, &text).is_err() {
        return reply(500, UNAVAILABLE, json!({}));
    }
    let Some(sched) = cfg.scheduler.as_ref() else {
        return reply(500, UNAVAILABLE, json!({}));
    };
    sched.reload();
    drop(one);
    log(&format!(
        "Schedule {new_id}: {}.",
        match kind {
            _ if run => "run by an administrator",
            "" => "changed",
            "delete" => "deleted",
            _ => "created",
        }
    ));
    let mut shown = j["schedules"]
        .as_array()
        .and_then(|l| l.iter().find(|s| s["id"] == new_id))
        .map(|s| api_schedule(cfg, s));
    if run {
        let Some(s) = shown.as_mut() else {
            return reply(500, UNAVAILABLE, json!({}));
        };
        let name = s["name"].as_str().unwrap_or_default().to_string();
        match sched.start_named(&name) {
            // As it was started, even when the run has ended meanwhile.
            Start::Started => s["status"] = json!("RUNNING"),
            Start::StillRunning => return conflict("The schedule is already running"),
            Start::Missing => return reply(500, UNAVAILABLE, json!({})),
        }
        // A run that fails soon is told at once; `lastError` tells the others.
        if sched.wait_named(&name, RUN_WAIT) == Some(false) {
            return reply_text(
                500,
                UNAVAILABLE,
                "The schedule ran and failed: see Event.log",
                json!({}),
            );
        }
    }
    match shown {
        Some(s) => ok(json!({"schedule": s})),
        None => ok(json!({"schedule": {"id": new_id.to_string()}})),
    }
}

/// `/server/certificate/…` (SEC-02): the certificate presented, a signing
/// request, an import (or renewal), a removal. Keys never go to the log.
fn certificate(cfg: &Config, method: &str, op: &str, b: &Json) -> Reply {
    let Some(certs) = cfg.certs.as_ref() else {
        return conflict("No certificate folder: start with --certs DIR");
    };
    let shown = |i: &crate::certs::Info| {
        json!({"subjectName": i.subject, "issuerName": i.issuer,
               "expirationDate": i.not_after, "expired": i.expired})
    };
    match (method, op) {
        ("GET", "info") => match certs.info() {
            Some(i) => ok(json!({"certificate": shown(&i)})),
            None => reply(500, UNAVAILABLE, json!({})),
        },
        ("PATCH", "csr") => {
            let subject = b["subject"]
                .as_str()
                .and_then(dataapi::base64_decode)
                .and_then(|s| String::from_utf8(s).ok());
            let Some(subject) = subject else {
                return bad("subject must be the base64 of /CN=…/O=…");
            };
            match certs.request(&subject, b["ecparam"].as_str()) {
                Ok(csr) => {
                    // The key is encrypted with the server's secret, not
                    // with `password`: the import needs no password then.
                    log(&format!("Certificate signing request for {subject:?}."));
                    ok(json!({"csr": csr}))
                }
                Err(e) => bad(&e),
            }
        }
        ("PATCH", "import") => {
            let Some(cert) = b["certificate"].as_str() else {
                return bad("certificate is missing");
            };
            let r = certs.import(
                cert,
                b["privateKey"].as_str(),
                b["password"].as_str(),
                b["intermediateCertificates"].as_str(),
                b["expiredCertificate"].as_bool().unwrap_or(false),
            );
            match r {
                Ok(i) => {
                    log(&format!(
                        "Certificate imported: {:?} (issuer {:?}).",
                        i.subject, i.issuer
                    ));
                    ok(json!({"certificate": shown(&i)}))
                }
                Err(e) => bad(&e),
            }
        }
        ("DELETE", "delete") => match certs.delete() {
            Ok(()) => {
                log("Certificate deleted, a self-signed one is presented.");
                ok(json!({}))
            }
            Err(e) => reply_text(404, UNAVAILABLE, &e, json!({})),
        },
        _ => reply_text(
            501,
            UNAVAILABLE,
            "Not supported by basecraft-server",
            json!({}),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::duplicate_mod)]
    #[path = "../../../tests/common/mod.rs"]
    mod common;

    /// A role's home folder is compared with the folder of each file, name
    /// by name.
    #[test]
    fn home_folder_is_the_files_own() {
        let (a, _) = common::build("adm-home-a");
        let (b, _) = common::build("adm-home-b");
        let _ = std::fs::rename(b.join("Test.fmp12"), b.join("Other.fmp12"));
        let mut host =
            crate::hosting::Host::open_dir(&a, crate::random_u64).unwrap_or_else(|e| panic!("{e}"));
        assert!(host.add_dir(&b, crate::random_u64).is_ok());
        let cfg = Config::new("t".into(), std::sync::Arc::new(host));
        let seen = |home: String| {
            let r = Role {
                id: 1,
                name: "r".into(),
                hash: String::new(),
                home,
                privileges: vec![Privilege::Database],
                group: String::new(),
            };
            let files: Vec<&str> = cfg
                .host
                .files
                .iter()
                .filter(|f| visible(Some(&r), f))
                .map(|f| f.name.as_str())
                .collect();
            (files, allowed(&cfg, &r, "POST", &["databases", "upload"]))
        };
        assert_eq!(seen(folder(&a)), (vec!["Test.fmp12"], true));
        assert_eq!(seen(folder(&b)), (vec!["Other.fmp12"], false));
        assert_eq!(seen(String::new()).0.len(), 2);
        // The start of a folder's name is another folder.
        let short = folder(&a).replace("adm-home-a", "adm-home");
        let short = short.trim_end_matches('/').to_string();
        assert_eq!(seen(short[..short.len() - 1].to_string()), (vec![], false));
        for d in [a, b] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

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
            "name": "Nightly", "enabled": false, "sendEmail": "ops@example.com, boss@example.com",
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
        assert_eq!(parsed[0].email, ["ops@example.com", "boss@example.com"]);
        let cfg = Config::new("t".into(), Default::default());
        let back = api_schedule(&cfg, &file["schedules"][0]);
        let w = &back["weeklyType"];
        assert_eq!(w["daysOfTheWeek"], json!(["MON", "FRI"]));
        assert_eq!(w["startTimeStamp"], "2026-12-04T02:30:00");
        assert_eq!(w["repeatTask"]["repeatInterval"], "HOURS");
        assert_eq!(w["repeatTask"]["repeatFrequency"], 2);
        assert_eq!(back["backupType"]["maxBackups"], 3);
        assert_eq!(back["backupType"]["resourceType"], "SINGLE_DB");
        assert_eq!(back["sendEmail"], "ops@example.com,boss@example.com");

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

    /// An edit made through a running account (a role change) starts
    /// from the file as it is now, so it keeps a root password written
    /// beside the server (`fmsadmin resetpw`).
    #[test]
    fn edit_keeps_a_reset_made_beside_the_server() {
        let path = std::env::temp_dir().join(format!("bcs-edit-{}.json", std::process::id()));
        let ok = |r: Result<(), String>| r.unwrap_or_else(|e| panic!("{e}"));
        ok(Account::save(&path, "admin", "first secret", 1000));
        let running = Account::load(&path).unwrap_or_else(|e| panic!("{e}"));
        ok(Account::save(&path, "admin", "second secret", 1000));
        ok(running.edit(|a| {
            a.roles.clear();
            Ok(())
        }));
        let fresh = Account::load(&path).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(fresh.check("admin", "second secret"), Some(Who::Root));
        assert_eq!(running.check("admin", "second secret"), Some(Who::Root));
        let _ = std::fs::remove_file(&path);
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
