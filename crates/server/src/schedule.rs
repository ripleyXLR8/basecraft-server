//! Schedules (HOST-03, docs/admin/backups.md): backups and FileMaker
//! scripts run by the server at set times, read from a JSON file.

use std::collections::HashMap;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use serde_json::Value as Json;

use crate::backup;
use crate::hosting::{FileState, Host};

/// Local date and time, to the minute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalTime {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    /// 0 = Sunday.
    pub weekday: u32,
    /// Minutes since midnight.
    pub minute: u32,
    /// Minutes since 1970-01-01 00:00 local: one value per minute.
    pub serial: i64,
}

impl LocalTime {
    pub fn now() -> LocalTime {
        let utc = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        LocalTime::from_secs(utc + ::calc::functions::utc_offset_secs())
    }

    /// From seconds since 1970-01-01 00:00 local time.
    pub fn from_secs(secs: i64) -> LocalTime {
        let days = secs.div_euclid(86_400);
        // Civil date from a day count (H. Hinnant's algorithm).
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        LocalTime {
            year: yoe + era * 400 + i64::from(month <= 2),
            month,
            day,
            weekday: (days + 4).rem_euclid(7) as u32,
            minute: (secs.rem_euclid(86_400) / 60) as u32,
            serial: secs.div_euclid(60),
        }
    }
}

/// What a schedule runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Task {
    Backup {
        /// None: the server's backup folder (`--backups`).
        to: Option<PathBuf>,
        /// Empty: every hosted file.
        databases: Vec<String>,
        options: backup::Options,
    },
    Script {
        database: String,
        script: String,
        parameter: String,
        account: String,
        password: String,
        /// Minutes; 0 for none.
        time_limit: u32,
        /// Past the time limit, the script's changes are not saved.
        abort: bool,
    },
    /// Database verification: each file's consistency check, as a
    /// backup's verify does.
    Verify {
        /// Empty: every hosted file.
        databases: Vec<String>,
    },
    /// A message to the FileMaker Pro clients of some files.
    Message {
        text: String,
        databases: Vec<String>,
    },
    /// A program of the scripts folder (`--scripts-dir`), run without a
    /// shell.
    System {
        /// A file name in the scripts folder.
        script: String,
        /// Arguments, split at white space.
        parameter: String,
        /// Minutes; 0 for none.
        time_limit: u32,
        /// Past the time limit, the program is stopped.
        abort: bool,
    },
    /// A script sequence: a program of the scripts folder before, a
    /// FileMaker script (a [`Task::Script`]), a program after; at least
    /// one of the programs, each run with the FileMaker script's time
    /// limit. A failing program before stops the sequence; the program
    /// after runs once the script has run, and must exit with 0.
    Sequence {
        /// (program, parameter) run first.
        pre: Option<(String, String)>,
        /// The [`Task::Script`] in the middle.
        script: Box<Task>,
        /// (program, parameter) run last.
        post: Option<(String, String)>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule {
    pub name: String,
    pub enabled: bool,
    /// First (or only) run of the day, minutes since midnight.
    pub at: u32,
    /// Days it runs, bit 0 = Sunday; all days when every bit is set.
    pub days: u8,
    /// Repeat every this many minutes from `at` to `until`; 0: once a day.
    pub every: u32,
    pub until: u32,
    /// First day it may run, as days since 1970-01-01 (`start`).
    pub start: Option<i64>,
    /// Last day it may run (`end`).
    pub end: Option<i64>,
    /// Runs on `start` only.
    pub once: bool,
    /// Every N days from `start` (0 or 1: every day of `days`).
    pub every_days: u32,
    pub task: Task,
    /// "Send email notification" (`send_email`): told of every run,
    /// completed or failed.
    pub email: Vec<String>,
}

impl Schedule {
    pub fn due(&self, t: &LocalTime) -> bool {
        let day = t.serial.div_euclid(1440);
        let on_day = match self.start {
            Some(s) if self.once => day == s,
            Some(s) => {
                day >= s && (self.every_days < 2 || (day - s) % i64::from(self.every_days) == 0)
            }
            None => true,
        };
        self.enabled
            && on_day
            && self.end.is_none_or(|e| day <= e)
            && (self.once || self.days & (1 << t.weekday) != 0)
            && match self.every {
                0 => t.minute == self.at,
                n => {
                    t.minute >= self.at
                        && t.minute <= self.until
                        && (t.minute - self.at).is_multiple_of(n)
                }
            }
    }

    /// The first minute after `now` it is due; `None` when it is disabled
    /// or never runs again.
    pub fn next_run(&self, now: &LocalTime) -> Option<LocalTime> {
        let today = now.serial.div_euclid(1440);
        let first = self.start.map_or(today, |s| s.max(today));
        // Every N days (999 at most) on some days of the week: the days
        // come round after 7 x 999 at the latest.
        (first..=first + 7 * 999).find_map(|day| {
            let at = |minute: u32| LocalTime::from_secs((day * 1440 + i64::from(minute)) * 60);
            if !self.due(&at(self.at)) {
                return None;
            }
            let last = if self.every == 0 { self.at } else { self.until };
            (self.at..=last)
                .step_by(self.every.max(1) as usize)
                .map(at)
                .find(|t| t.serial > now.serial)
        })
    }
}

/// A folder as the API and `fmsadmin` name it (`filewin:/D:/Backups/`,
/// `filelinux:/opt/Backups/`), or a plain path, as a path of this system.
pub fn disk_path(text: &str) -> PathBuf {
    let t = text.trim();
    PathBuf::from(
        t.strip_prefix("filewin:/")
            .or_else(|| t.strip_prefix("filelinux:"))
            .unwrap_or(t),
    )
}

const DAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

fn hhmm(s: &str) -> Option<u32> {
    let (h, m) = s.split_once(':')?;
    let (h, m): (u32, u32) = (h.trim().parse().ok()?, m.trim().parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

/// Days since 1970-01-01 of a date `YYYY-MM-DD` (H. Hinnant's
/// algorithm, the inverse of [`LocalTime::from_secs`]).
pub fn epoch_day(text: &str) -> Option<i64> {
    let mut p = text.trim().splitn(3, '-');
    let y: i64 = p.next()?.parse().ok()?;
    let m: i64 = p.next()?.parse().ok()?;
    let d: i64 = p.next()?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let day = era * 146_097 + doe - 719_468;
    // No 31 February.
    (i64::from(LocalTime::from_secs(day * 86_400).day) == d).then_some(day)
}

/// Hosted file names of a task's `databases` list.
fn names(s: &Json) -> Vec<String> {
    s["databases"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|d| d.as_str().map(str::to_string))
        .collect()
}

/// Reads the schedule file (docs/admin/backups.md §3).
pub fn parse(text: &str) -> Result<Vec<Schedule>, String> {
    let j: Json = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let list = j["schedules"].as_array().ok_or("no \"schedules\" array")?;
    let mut out: Vec<Schedule> = Vec::new();
    for s in list {
        let name = s["name"]
            .as_str()
            .ok_or("a schedule has no name")?
            .to_string();
        let err = |m: &str| format!("schedule {name:?}: {m}");
        if out.iter().any(|o| o.name == name) {
            return Err(err("two schedules have this name"));
        }
        let time = |k: &str, d: u32| match &s[k] {
            Json::Null => Ok(d),
            v => v
                .as_str()
                .and_then(hhmm)
                .ok_or_else(|| err(&format!("{k} is not HH:MM"))),
        };
        let at = time("at", 0)?;
        let until = time("until", 23 * 60 + 59)?;
        let days = match &s["days"] {
            Json::Null => 0x7F,
            v => {
                let mut bits = 0u8;
                for d in v.as_array().ok_or_else(|| err("days is not a list"))? {
                    let d = d.as_str().unwrap_or("").to_lowercase();
                    let i = DAYS
                        .iter()
                        .position(|x| d.starts_with(x))
                        .ok_or_else(|| err(&format!("unknown day {d:?}")))?;
                    bits |= 1 << i;
                }
                bits
            }
        };
        let every = match &s["every_minutes"] {
            Json::Null => 0,
            v => v
                .as_u64()
                .filter(|n| (1..=1440).contains(n))
                .ok_or_else(|| err("every_minutes is not 1 to 1440"))? as u32,
        };
        let date = |k: &str| match &s[k] {
            Json::Null => Ok(None),
            v => v
                .as_str()
                .and_then(epoch_day)
                .map(Some)
                .ok_or_else(|| err(&format!("{k} is not YYYY-MM-DD"))),
        };
        let (start, end) = (date("start")?, date("end")?);
        let once = s["once"].as_bool().unwrap_or(false);
        if once && start.is_none() {
            return Err(err("once needs a start date"));
        }
        let every_days = match &s["every_days"] {
            Json::Null => 0,
            v => v
                .as_u64()
                .filter(|n| (1..=999).contains(n))
                .ok_or_else(|| err("every_days is not 1 to 999"))? as u32,
        };
        if every > 0 && until < at {
            return Err(err(
                "until is before at: use two schedules to pass midnight",
            ));
        }
        if every_days > 1 && start.is_none() {
            return Err(err("every_days needs a start date"));
        }
        let whole = |o: &Json, k: &str| match &o[k] {
            Json::Null => Ok(0),
            v => v
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| err(&format!("{k} is not a whole number"))),
        };
        let text = |o: &Json, k: &str| o[k].as_str().map(str::to_string);
        let kinds = [
            "backup",
            "script",
            "verify",
            "message",
            "system_script",
            "sequence",
        ];
        let given: Vec<&str> = kinds.into_iter().filter(|k| !s[*k].is_null()).collect();
        let fm_script = |x: &Json, part: &str| -> Result<Task, String> {
            Ok(Task::Script {
                database: text(x, "database")
                    .ok_or_else(|| err(&format!("{part}: no database")))?,
                script: text(x, "script").ok_or_else(|| err(&format!("{part}: no script")))?,
                parameter: text(x, "parameter").unwrap_or_default(),
                account: text(x, "account").ok_or_else(|| err(&format!("{part}: no account")))?,
                password: text(x, "password").unwrap_or_default(),
                time_limit: whole(x, "time_limit_minutes")?,
                abort: x["abort"].as_bool().unwrap_or(false),
            })
        };
        let program = |x: &Json, k: &str, p: &str| -> Result<Option<(String, String)>, String> {
            match text(x, k).filter(|n| !n.is_empty()) {
                None => Ok(None),
                Some(n) if safe_script_name(&n) => Ok(Some((n, text(x, p).unwrap_or_default()))),
                Some(_) => Err(err(&format!(
                    "sequence: {k} is a file name of the scripts folder"
                ))),
            }
        };
        let task = match (given.as_slice(), &s["backup"], &s["script"]) {
            (["sequence"], ..) => {
                let x = &s["sequence"];
                let pre = program(x, "pre_script", "pre_parameter")?;
                let post = program(x, "post_script", "post_parameter")?;
                if pre.is_none() && post.is_none() {
                    return Err(err("sequence: needs pre_script or post_script"));
                }
                Task::Sequence {
                    pre,
                    script: Box::new(fm_script(x, "sequence")?),
                    post,
                }
            }
            (["verify"], ..) => Task::Verify {
                databases: names(&s["verify"]),
            },
            (["message"], ..) => Task::Message {
                text: text(&s["message"], "text")
                    .filter(|t| !t.trim().is_empty())
                    .ok_or_else(|| err("message: no text"))?,
                databases: names(&s["message"]),
            },
            (["system_script"], ..) => {
                let x = &s["system_script"];
                let script = text(x, "script").ok_or_else(|| err("system_script: no script"))?;
                if !safe_script_name(&script) {
                    return Err(err(
                        "system_script: the script is a file name of the scripts folder",
                    ));
                }
                Task::System {
                    script,
                    parameter: text(x, "parameter").unwrap_or_default(),
                    time_limit: whole(x, "time_limit_minutes")?,
                    abort: x["abort"].as_bool().unwrap_or(false),
                }
            }
            ([_], b @ Json::Object(_), Json::Null) => {
                let options = backup::Options {
                    keep: whole(b, "keep")? as usize,
                    verify: b["verify"].as_bool().unwrap_or(false),
                    clone: b["clone"].as_bool().unwrap_or(false),
                };
                if !backup::valid_label(&name) {
                    return Err(err(
                        "a backup schedule's name is a folder name: letters, digits, space, - _ .",
                    ));
                }
                // Their folders are told apart by this name alone.
                if ["Backup", backup::PROGRESSIVE]
                    .iter()
                    .any(|n| name.eq_ignore_ascii_case(n))
                {
                    return Err(err(
                        "this name is kept for on-demand and progressive backups",
                    ));
                }
                Task::Backup {
                    to: text(b, "to").map(|t| disk_path(&t)),
                    databases: b["databases"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|d| d.as_str().map(str::to_string))
                        .collect(),
                    options,
                }
            }
            ([_], Json::Null, x @ Json::Object(_)) => fm_script(x, "script")?,
            _ => {
                return Err(err(
                    "needs exactly one of \"backup\", \"script\", \"verify\", \"message\", \"system_script\" and \"sequence\"",
                ));
            }
        };
        let email = match &s["send_email"] {
            Json::Null => Vec::new(),
            Json::String(t) => crate::mail::addresses(t),
            Json::Array(l) => l
                .iter()
                .filter_map(Json::as_str)
                .flat_map(crate::mail::addresses)
                .collect(),
            _ => return Err(err("send_email is not a list of addresses")),
        };
        out.push(Schedule {
            enabled: s["enabled"].as_bool().unwrap_or(true),
            name,
            at,
            days,
            every,
            until,
            start,
            end,
            once,
            every_days,
            task,
            email,
        });
    }
    Ok(out)
}

/// [`parse`] schedule by schedule: those it takes, and why it refuses the
/// others. `Err` when the text is not a schedule file at all.
pub fn parse_each(text: &str) -> Result<(Vec<Schedule>, Vec<String>), String> {
    let j: Json = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let list = j["schedules"].as_array().ok_or("no \"schedules\" array")?;
    let (mut out, mut refused) = (Vec::<Schedule>::new(), Vec::new());
    for s in list {
        match parse(&serde_json::json!({ "schedules": [s] }).to_string()) {
            Ok(one) => {
                for s in one {
                    if out.iter().any(|o| o.name == s.name) {
                        refused.push(format!(
                            "schedule {:?}: two schedules have this name",
                            s.name
                        ));
                    } else {
                        out.push(s);
                    }
                }
            }
            Err(e) => refused.push(e),
        }
    }
    Ok((out, refused))
}

pub use crate::logs::event;

/// A program name the scripts folder may hold: one plain file name.
fn safe_script_name(n: &str) -> bool {
    !n.is_empty()
        && !n.starts_with('.')
        && !n.contains(['/', '\\', ':'])
        && !n.chars().any(char::is_control)
}

/// Runs program `script` of `dir` with `parameter` split at white space,
/// no shell; its exit code. Past `time_limit` minutes with `abort`, the
/// program is stopped.
pub fn run_system(
    dir: &Path,
    script: &str,
    parameter: &str,
    time_limit: u32,
    abort: bool,
) -> Result<i32, String> {
    if !safe_script_name(script) {
        return Err("not a file name of the scripts folder".into());
    }
    let path = dir.join(script);
    if !path.is_file() {
        return Err(format!("{} not found", path.display()));
    }
    let mut child = std::process::Command::new(&path)
        .args(parameter.split_whitespace())
        .current_dir(dir)
        .stdin(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let limit = (time_limit > 0).then(|| Duration::from_secs(u64::from(time_limit) * 60));
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status.code().unwrap_or(-1)),
            Ok(None) => {}
            Err(e) => return Err(e.to_string()),
        }
        if abort && limit.is_some_and(|l| start.elapsed() > l) {
            // The child we started, by its own handle.
            let _ = child.kill();
            let _ = child.wait();
            return Err("time limit reached, stopped".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The open and paused files a task names (all of them when none).
fn files_of<'a>(host: &'a Host, only: &[String]) -> Vec<&'a crate::hosting::Hosted> {
    host.files
        .iter()
        .filter(|f| f.state() != FileState::Closed)
        .filter(|f| {
            only.is_empty()
                || only
                    .iter()
                    .any(|o| host.by_name(o).is_some_and(|h| h.id == f.id))
        })
        .collect()
}

/// Verifies files of `host`: each one's bytes, read under its store
/// lock, pass BaseCraft's consistency check. The names that failed.
pub fn verify_files(host: &Host, only: &[String]) -> Vec<String> {
    let mut failed = Vec::new();
    for f in files_of(host, only) {
        let ok = f
            .lock_store()
            .map(|st| backup::verify(st.file.bytes()))
            .unwrap_or(false);
        event(
            if ok { "Information" } else { "Error" },
            0,
            &format!(
                "Database \"{}\" {} the consistency check.",
                f.name,
                if ok { "passed" } else { "failed" }
            ),
        );
        if !ok {
            failed.push(f.name.clone());
        }
    }
    failed
}

/// A message to the FileMaker Pro sessions of some files: logged with
/// the number of sessions it is for. How FileMaker Server shows it in
/// FileMaker Pro was not captured, so it is not sent to them.
pub fn send_message(host: &Host, only: &[String], text: &str) -> usize {
    let ids: Vec<u32> = files_of(host, only).iter().map(|f| f.id).collect();
    let mut owners: Vec<u64> = host
        .subs
        .lock()
        .map(|s| {
            s.iter()
                .filter(|x| ids.contains(&x.file))
                .map(|x| x.owner)
                .collect()
        })
        .unwrap_or_default();
    owners.sort_unstable();
    owners.dedup();
    event(
        "Information",
        0,
        &format!("Message for {} client(s): {text:?}", owners.len()),
    );
    owners.len()
}

/// "Command is unavailable".
const UNAVAILABLE: u32 = 3;
/// "Script not found" (FileMaker error 104).
const NO_SCRIPT: u32 = 104;
/// Our code for a run past its time limit with abort set: nothing saved.
pub const TIME_LIMIT: u32 = 0xFFFF;

/// Runs `script` of a hosted file as `account`, saves the records it
/// changed and announces them to every session of the file. Returns the
/// script result and its last error.
pub fn run_script(host: &Host, task: &Task) -> Result<(String, u32), u32> {
    let Task::Script {
        database,
        script,
        parameter,
        account,
        password,
        time_limit,
        abort,
    } = task
    else {
        return Err(UNAVAILABLE);
    };
    let f = host.by_name(database).ok_or(UNAVAILABLE)?;
    if f.state() != FileState::Open {
        return Err(UNAVAILABLE);
    }
    // A session of its own: no client owns its locks.
    let owner = crate::perform::new_owner();
    let limit = (*time_limit > 0).then(|| Duration::from_secs(u64::from(*time_limit) * 60));
    // From the script's start: waiting for another one does not count.
    let start = std::cell::Cell::new(Instant::now());
    let over = || limit.is_some_and(|l| start.get().elapsed() > l);
    let (out, saved) = crate::scripts::transact(f, owner, account, password, |db, file| {
        let id = fmp12::scripts::scripts(file)
            .map_err(|_| UNAVAILABLE)?
            .iter()
            .find(|s| s.name == *script && !s.is_folder() && !s.is_separator())
            .map(|s| s.id)
            .ok_or(NO_SCRIPT)?;
        start.set(Instant::now());
        // Closing the file (the server stopping closes them all) ends it too.
        let stop = || *abort && over();
        match crate::scripts::session(db, file, &f.name, id, parameter, &stop)? {
            Some((out, _)) if !(*abort && over()) => Ok(out),
            _ if *abort && over() => Err(TIME_LIMIT),
            _ => Err(UNAVAILABLE),
        }
    })?;
    for (c, k) in &saved.changes {
        host.notify(f.id, owner, |sub| {
            crate::notify::message(*c, sub.session, sub.id, k)
        });
    }
    if over() {
        event(
            "Warning",
            0,
            &format!("Schedule script {script:?} ran past its time limit."),
        );
    }
    Ok((
        out.result.to_text(),
        if saved.error != 0 {
            saved.error
        } else {
            out.last_error
        },
    ))
}

/// How a schedule's runs go, since the server started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Runs {
    pub running: bool,
    /// The start of the last finished run, and whether it succeeded.
    pub last: Option<(SystemTime, bool)>,
}

/// The minutes the scheduler has looked at, in local time
/// ([`LocalTime::serial`]).
struct Ticks {
    last: i64,
    /// The last minute whose once-a-day schedules have run: ahead of `last`
    /// in the hour repeated when daylight saving ends.
    daily: i64,
}

impl Ticks {
    fn new(now: i64) -> Ticks {
        Ticks {
            last: now,
            daily: now,
        }
    }

    /// The minutes since the last tick (a sleep may skip some, up to a
    /// day), for repeating schedules and for the others: each due schedule
    /// runs once. Then how far the clock went back, 0 if it did not. Back
    /// an hour or less, a daily schedule does not run a second time.
    fn next(&mut self, now: i64) -> (RangeInclusive<i64>, RangeInclusive<i64>, i64) {
        // A minute or two is the clock being set right.
        let back = Some(self.last - now).filter(|b| *b > 2).unwrap_or(0);
        if back > 0 {
            self.last = now - 1;
        }
        if back > 60 {
            self.daily = now - 1;
        }
        let since = |last: i64| (last + 1).max(now - 1440)..=now;
        let out = (since(self.last), since(self.daily), back);
        self.last = self.last.max(now);
        self.daily = self.daily.max(now);
        out
    }
}

/// What [`Scheduler::start_named`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    Started,
    /// Its last run goes on: not started again.
    StillRunning,
    /// No schedule has this name.
    Missing,
}

/// The server's schedules and where backups go by default.
pub struct Scheduler {
    pub host: Arc<Host>,
    /// The schedule file; None when only on-demand backups are used.
    pub file: Option<PathBuf>,
    /// `--backups`: the default backup folder.
    pub backups: Option<PathBuf>,
    pub schedules: Mutex<Vec<Schedule>>,
    /// `--scripts-dir`: the programs system-script schedules may run.
    pub scripts_dir: Option<PathBuf>,
    /// "Use schedules" off (Admin API): nothing runs at its time; Run
    /// Now still runs.
    pub paused: std::sync::atomic::AtomicBool,
    /// How each schedule's runs go, by name: each on its own thread, never
    /// twice at once. One no longer in the file is forgotten once it ended.
    // ponytail: in memory only, lost at a restart.
    runs: Mutex<HashMap<String, Runs>>,
    /// The SMTP server for e-mail notifications (settings `email`).
    pub mail: Option<crate::mail::Smtp>,
}

impl Scheduler {
    pub fn new(host: Arc<Host>, file: Option<PathBuf>, backups: Option<PathBuf>) -> Scheduler {
        Scheduler {
            host,
            file,
            backups,
            schedules: Mutex::new(Vec::new()),
            scripts_dir: None,
            paused: Default::default(),
            runs: Mutex::default(),
            mail: None,
        }
    }

    /// Mails how schedule `s` went: to its own addresses, and when it
    /// failed to the server's notification addresses too (FileMaker
    /// Server sends two messages then, public Claris documentation).
    fn notify(&self, s: &Schedule, ok: bool) {
        let Some(m) = &self.mail else {
            if !s.email.is_empty() {
                event(
                    "Warning",
                    0,
                    &format!("Schedule \"{}\": no SMTP server for its e-mail.", s.name),
                );
            }
            return;
        };
        let host = crate::logs::host_name();
        let how = if ok { "completed" } else { "failed" };
        let subject = format!("FileMaker Server {host}: schedule \"{}\" {how}", s.name);
        let body = format!(
            "Schedule \"{}\" {how} on {host} at {}.

See Event.log for details.
",
            s.name,
            crate::logs::stamp(SystemTime::now(), ::calc::functions::utc_offset_secs()),
        );
        let mut lists = vec![&s.email];
        if !ok && m.notify {
            lists.push(&m.to);
        }
        for to in lists.into_iter().filter(|l| !l.is_empty()) {
            match m.send(to, &subject, &body) {
                Ok(()) => event(
                    "Information",
                    0,
                    &format!("Schedule \"{}\": e-mail sent to {}.", s.name, to.join(", ")),
                ),
                Err(e) => event(
                    "Error",
                    0,
                    &format!("Schedule \"{}\": e-mail not sent: {e}", s.name),
                ),
            }
        }
    }

    /// Reads the schedule file again, without the schedules that are wrong
    /// (logged); when it is no schedule file the old schedules stay.
    pub fn reload(&self) {
        let Some(path) = &self.file else { return };
        match std::fs::read_to_string(path)
            .map_err(|e| e.to_string())
            .and_then(|t| parse_each(&t))
        {
            Ok((list, refused)) => {
                for e in refused {
                    event("Error", 0, &format!("Schedule not loaded: {e}"));
                }
                for s in &list {
                    event(
                        "Information",
                        0,
                        &format!(
                            "Schedule \"{}\" loaded: {}.",
                            s.name,
                            if s.enabled { "enabled" } else { "disabled" }
                        ),
                    );
                }
                self.all_runs()
                    .retain(|n, r| r.running || list.iter().any(|s| s.name == *n));
                if let Ok(mut l) = self.schedules.lock() {
                    *l = list;
                }
            }
            Err(e) => event(
                "Error",
                0,
                &format!("Schedule file {}: {e}", path.display()),
            ),
        }
    }

    /// Schedule `name`, as last read.
    pub fn named(&self, name: &str) -> Option<Schedule> {
        let l = self.schedules.lock().ok()?;
        l.iter().find(|s| s.name == name).cloned()
    }

    /// How the runs of schedule `name` go.
    pub fn runs(&self, name: &str) -> Runs {
        self.all_runs().get(name).copied().unwrap_or_default()
    }

    fn all_runs(&self) -> MutexGuard<'_, HashMap<String, Runs>> {
        self.runs.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Schedule `name` is running now.
    pub fn is_running(&self, name: &str) -> bool {
        self.runs(name).running
    }

    /// Starts schedule `name` on its own thread, enabled or not: it is
    /// running ([`Scheduler::is_running`]) when this returns.
    pub fn start_named(self: &Arc<Self>, name: &str) -> Start {
        let Some(s) = self.named(name) else {
            return Start::Missing;
        };
        if !self.claim(name) {
            return Start::StillRunning;
        }
        let me = self.clone();
        std::thread::spawn(move || me.run_claimed(&s));
        Start::Started
    }

    /// Waits up to `most` for the run of schedule `name` to end: whether
    /// it succeeded, `None` when it goes on.
    pub fn wait_named(&self, name: &str, most: Duration) -> Option<bool> {
        let began = Instant::now();
        loop {
            let r = self.runs(name);
            if !r.running {
                return r.last.map(|(_, ok)| ok);
            }
            if began.elapsed() >= most {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Marks schedule `name` as running; false, with a warning, when it is.
    fn claim(&self, name: &str) -> bool {
        let new = {
            let mut all = self.all_runs();
            let r = all.entry(name.to_string()).or_default();
            !std::mem::replace(&mut r.running, true)
        };
        if !new {
            event(
                "Warning",
                0,
                &format!("Schedule \"{name}\" skipped: still running."),
            );
        }
        new
    }

    /// [`Scheduler::start_named`], back when the run has ended: whether it
    /// succeeded (false too when it was running already), `None` when there
    /// is no such schedule.
    pub fn run_named(&self, name: &str) -> Option<bool> {
        self.named(name).map(|s| self.run(&s))
    }

    /// An on-demand backup of every hosted file, kept (FileMaker Server's
    /// Back Up Now), into `to` or the default backup folder.
    pub fn backup_now(
        &self,
        only: &[String],
        opts: backup::Options,
        to: Option<&Path>,
    ) -> Result<backup::Report, String> {
        let root = to
            .or(self.backups.as_deref())
            .ok_or("no backup folder: start with --backups DIR")?;
        let r = backup::hosted(&self.host, root, "Backup", only, opts)?;
        event(
            crate::logs::INFO,
            0,
            &format!("Backup: {} file(s) to {}.", r.files.len(), r.dir.display()),
        );
        Ok(r)
    }

    /// Runs one schedule and logs how it went; true when it succeeded.
    /// Skipped, with a warning, while its last run goes on.
    pub fn run(&self, s: &Schedule) -> bool {
        self.claim(&s.name) && self.run_claimed(s)
    }

    /// [`Scheduler::run`] of a schedule just marked as running.
    fn run_claimed(&self, s: &Schedule) -> bool {
        /// The end of the run is noted when dropped, however it ends.
        struct Running<'a> {
            of: &'a Scheduler,
            name: &'a str,
            began: SystemTime,
            ok: bool,
        }
        impl Drop for Running<'_> {
            fn drop(&mut self) {
                let ended = Runs {
                    running: false,
                    last: Some((self.began, self.ok)),
                };
                self.of.all_runs().insert(self.name.to_string(), ended);
            }
        }
        let mut one = Running {
            of: self,
            name: &s.name,
            began: SystemTime::now(),
            ok: false,
        };
        event(
            "Information",
            148,
            &format!("Schedule \"{}\" running.", s.name),
        );
        let ok = match &s.task {
            Task::Backup {
                to,
                databases,
                options,
            } => match to.as_deref().or(self.backups.as_deref()) {
                None => {
                    event(
                        "Error",
                        0,
                        &format!("Schedule \"{}\": no backup folder.", s.name),
                    );
                    false
                }
                Some(root) => {
                    match backup::hosted(&self.host, root, &s.name, databases, *options) {
                        Ok(r) => {
                            for f in &r.failed {
                                event(
                                    "Error",
                                    0,
                                    &format!(
                                        "Backup of \"{f}\" failed the consistency check or has no clone."
                                    ),
                                );
                            }
                            for d in &r.removed {
                                event(
                                    "Information",
                                    0,
                                    &format!("Removed old backup {}.", d.display()),
                                );
                            }
                            event(
                                "Information",
                                0,
                                &format!(
                                    "Schedule \"{}\": {} file(s) backed up to {}.",
                                    s.name,
                                    r.files.len(),
                                    r.dir.display()
                                ),
                            );
                            r.failed.is_empty()
                        }
                        Err(e) => {
                            event("Error", 0, &format!("Schedule \"{}\": {e}", s.name));
                            false
                        }
                    }
                }
            },
            Task::Verify { databases } => verify_files(&self.host, databases).is_empty(),
            Task::Message { text, databases } => {
                send_message(&self.host, databases, text);
                true
            }
            Task::System {
                script,
                parameter,
                time_limit,
                abort,
            } => self.system(&s.name, script, parameter, *time_limit, *abort),
            Task::Script { .. } => self.fm_script(&s.name, &s.task),
            Task::Sequence { pre, script, post } => {
                let (limit, abort) = match **script {
                    Task::Script {
                        time_limit, abort, ..
                    } => (time_limit, abort),
                    _ => (0, false),
                };
                let part = |p: &Option<(String, String)>| {
                    p.as_ref()
                        .is_none_or(|(x, a)| self.system(&s.name, x, a, limit, abort))
                };
                // The program after runs even when the FileMaker script
                // fails, and must exit with 0 for the schedule to succeed
                // (public Claris documentation).
                part(pre) && {
                    let fm = self.fm_script(&s.name, script);
                    part(post) && fm
                }
            }
        };
        event(
            if ok { "Information" } else { "Error" },
            if ok { 150 } else { 0 },
            &format!(
                "Schedule \"{}\" {}.",
                s.name,
                if ok { "completed" } else { "failed" }
            ),
        );
        one.ok = ok;
        drop(one);
        self.notify(s, ok);
        ok
    }

    /// A program of the scripts folder, for schedule `name`; true when
    /// it exits with 0.
    fn system(&self, name: &str, script: &str, parameter: &str, limit: u32, abort: bool) -> bool {
        let r = match &self.scripts_dir {
            Some(dir) => run_system(dir, script, parameter, limit, abort),
            None => Err("no scripts folder: start with --scripts-dir DIR".into()),
        };
        match r {
            Ok(code) => {
                event(
                    if code == 0 { "Information" } else { "Error" },
                    0,
                    &format!("Schedule \"{name}\": system script {script:?} exited with {code}."),
                );
                code == 0
            }
            Err(e) => {
                event(
                    "Error",
                    0,
                    &format!("Schedule \"{name}\": system script {script:?}: {e}"),
                );
                false
            }
        }
    }

    /// The FileMaker script of `task` ([`Task::Script`]), for schedule
    /// `name`; true when it ends with error 0.
    fn fm_script(&self, name: &str, task: &Task) -> bool {
        let Task::Script { script, .. } = task else {
            return false;
        };
        match run_script(&self.host, task) {
            Ok((result, error)) => {
                event(
                    "Information",
                    0,
                    &format!(
                        "Schedule \"{name}\": script {script:?} ended, error {error}, result {result:?}."
                    ),
                );
                error == 0
            }
            Err(TIME_LIMIT) => {
                event(
                    "Warning",
                    0,
                    &format!("Schedule \"{name}\" aborted: time limit reached, changes not saved."),
                );
                false
            }
            Err(e) => {
                event(
                    "Error",
                    0,
                    &format!("Schedule \"{name}\": script {script:?} not run, error {e}."),
                );
                false
            }
        }
    }

    /// The scheduler thread: reloads the schedule file when it changes and
    /// runs each due schedule once in its minute.
    pub fn spawn(self: &Arc<Self>) {
        let me = self.clone();
        std::thread::spawn(move || {
            let mut seen: Option<SystemTime> = None;
            let mut ticks = Ticks::new(LocalTime::now().serial);
            loop {
                let m = me
                    .file
                    .as_deref()
                    .and_then(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok());
                if m != seen {
                    seen = m;
                    me.reload();
                }
                let now = LocalTime::now();
                let (repeating, daily, back) = ticks.next(now.serial);
                if back > 0 {
                    event(
                        "Warning",
                        0,
                        &format!("The clock went back {back} minutes: schedules go on from now."),
                    );
                }
                let due: Vec<Schedule> = me
                    .schedules
                    .lock()
                    .map(|l| {
                        l.iter()
                            .filter(|s| {
                                let minutes = if s.every > 0 { &repeating } else { &daily };
                                minutes
                                    .clone()
                                    .any(|m| s.due(&LocalTime::from_secs(m * 60)))
                            })
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default();
                if !me.paused.load(std::sync::atomic::Ordering::Relaxed) {
                    for s in due {
                        let me = me.clone();
                        std::thread::spawn(move || me.run(&s));
                    }
                }
                std::thread::sleep(Duration::from_secs(5));
            }
        });
    }
}

/// Reads a schedule file (for `basecraft-server` start-up checks), without
/// the schedules that are wrong: they do not keep the databases from being
/// hosted ([`Scheduler::reload`] logs them).
pub fn load(path: &Path) -> Result<Vec<Schedule>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse_each(&text).map(|(list, _)| list)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_time() {
        // 2026-12-04 15:25 is a Friday.
        let t = LocalTime::from_secs(1_796_397_900);
        assert_eq!(
            (t.year, t.month, t.day, t.weekday, t.minute),
            (2026, 12, 4, 5, 15 * 60 + 25)
        );
        let t = LocalTime::from_secs(951_782_400); // 2000-02-29 00:00, Tuesday
        assert_eq!(
            (t.year, t.month, t.day, t.weekday, t.minute),
            (2000, 2, 29, 2, 0)
        );
    }

    #[test]
    fn schedule_file_and_due_times() {
        let list = parse(
            r#"{"schedules": [
                {"name": "Daily", "at": "00:00", "backup": {"keep": 7, "verify": true}},
                {"name": "Hourly", "at": "08:00", "until": "18:00", "every_minutes": 60,
                 "days": ["Mon", "tue", "Friday"], "backup": {"to": "B", "databases": ["Test"]}},
                {"name": "Nightly script", "enabled": false, "at": "02:30",
                 "script": {"database": "Test", "script": "Clean", "account": "Admin",
                            "password": "x", "time_limit_minutes": 5, "abort": true}}
            ]}"#,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(list.len(), 3);
        let at = |wd: u32, h: u32, m: u32| LocalTime {
            year: 2026,
            month: 12,
            day: 4,
            weekday: wd,
            minute: h * 60 + m,
            serial: 0,
        };
        assert!(list[0].due(&at(0, 0, 0)));
        assert!(!list[0].due(&at(0, 0, 1)));
        assert!(list[1].due(&at(5, 9, 0)));
        assert!(list[1].due(&at(1, 18, 0)));
        assert!(!list[1].due(&at(5, 9, 30)));
        assert!(!list[1].due(&at(5, 19, 0)));
        assert!(!list[1].due(&at(3, 9, 0)));
        assert!(!list[2].due(&at(5, 2, 30)), "disabled");
        assert!(matches!(
            &list[2].task,
            Task::Script {
                time_limit: 5,
                abort: true,
                ..
            }
        ));
        for bad in [
            r#"{"schedules": [{"name": "x"}]}"#,
            r#"{"schedules": [{"name": "../x", "backup": {}}]}"#,
            r#"{"schedules": [{"name": "x", "at": "25:00", "backup": {}}]}"#,
            r#"{"schedules": [{"name": "x", "days": ["Moon"], "backup": {}}]}"#,
            r#"{"schedules": [{"name": "x", "backup": {}}, {"name": "x", "backup": {}}]}"#,
            r#"{"schedules": [{"name": "x", "at": "22:00", "until": "06:00", "every_minutes": 30, "backup": {}}]}"#,
            r#"{"schedules": [{"name": "x", "every_days": 3, "backup": {}}]}"#,
            r#"{"schedules": [{"name": "x", "start": "2026-02-31", "backup": {}}]}"#,
            r#"{"schedules": [{"name": "x", "backup": {"keep": "7"}}]}"#,
            r#"{"schedules": [{"name": "x", "system_script": {"script": "a", "time_limit_minutes": "30"}}]}"#,
            r#"{"schedules": [{"name": "backup", "backup": {}}]}"#,
            r#"{"schedules": [{"name": "Progressive", "backup": {}}]}"#,
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    #[allow(clippy::reversed_empty_ranges)]
    fn ticks_when_the_clock_goes_back() {
        // One minute at a time, then a sleep of ten.
        let mut t = Ticks::new(10_000);
        assert_eq!(t.next(10_000), (10_001..=10_000, 10_001..=10_000, 0));
        assert_eq!(t.next(10_010), (10_001..=10_010, 10_001..=10_010, 0));
        // Daylight saving ends: 60 minutes back. Repeating schedules go on
        // at once, daily ones wait for the first minute not seen yet.
        assert_eq!(t.next(9_950), (9_950..=9_950, 10_011..=9_950, 60));
        assert_eq!(t.next(9_951), (9_951..=9_951, 10_011..=9_951, 0));
        assert_eq!(t.next(10_012), (9_952..=10_012, 10_011..=10_012, 0));
        // A clock set right three days back: everything goes on from now.
        let now = 10_012 - 3 * 1440;
        assert_eq!(t.next(now), (now..=now, now..=now, 3 * 1440));
        assert_eq!(t.next(now + 1).1, now + 1..=now + 1);
        // Forward an hour: a daily schedule in the missing hour runs once.
        assert_eq!(t.next(now + 61).1, now + 2..=now + 61);
    }

    #[test]
    fn once_every_n_days_and_other_kinds() {
        assert_eq!(epoch_day("1970-01-01"), Some(0));
        let d = epoch_day("2026-12-04").unwrap_or_default();
        let t = LocalTime::from_secs(d * 86_400 + 15 * 3600);
        assert_eq!((t.year, t.month, t.day), (2026, 12, 4));
        assert_eq!(epoch_day("2026-13-01"), None);
        let list = parse(
            r#"{"schedules": [
                {"name": "Once", "once": true, "start": "2026-12-04", "at": "15:00",
                 "message": {"text": "Back in five", "databases": ["Test"]}},
                {"name": "Third day", "start": "2026-12-01", "end": "2026-12-31",
                 "every_days": 3, "at": "15:00", "verify": {}},
                {"name": "Tidy", "at": "15:00",
                 "system_script": {"script": "tidy.cmd", "parameter": "a b"}}
            ]}"#,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let at = |day: i64| LocalTime::from_secs(day * 86_400 + 15 * 3600);
        assert!(list[0].due(&at(d)));
        assert!(!list[0].due(&at(d + 1)));
        assert!(!list[0].due(&at(d - 7)));
        assert!(list[1].due(&at(d)), "Dec 1 + 3");
        assert!(!list[1].due(&at(d + 1)));
        assert!(list[1].due(&at(d + 3)));
        assert!(!list[1].due(&at(d - 6)), "before the start");
        assert!(!list[1].due(&at(d + 30)), "after the end");
        // The next run: after now, never for a past one.
        let next = |s: &Schedule, now: LocalTime| s.next_run(&now).map(|t| t.serial);
        assert_eq!(next(&list[0], at(d - 7)), Some(at(d).serial));
        assert_eq!(next(&list[0], at(d)), None);
        assert_eq!(next(&list[1], at(d)), Some(at(d + 3).serial));
        assert_eq!(next(&list[1], at(d + 30)), None);
        assert_eq!(next(&list[2], at(d)), Some(at(d + 1).serial));
        let mut hourly = list[2].clone();
        hourly.every = 60;
        assert_eq!(next(&hourly, at(d)), Some(at(d).serial + 60));
        assert!(matches!(&list[0].task, Task::Message { text, .. } if text == "Back in five"));
        assert!(matches!(list[1].task, Task::Verify { .. }));
        assert!(matches!(&list[2].task, Task::System { script, .. } if script == "tidy.cmd"));
        let seq = parse(
            r#"{"schedules": [{"name": "Seq", "sequence": {"post_script": "after.sh",
                "post_parameter": "x", "database": "T", "script": "S", "account": "A",
                "time_limit_minutes": 5}}]}"#,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        match &seq[0].task {
            Task::Sequence { pre, script, post } => {
                assert_eq!(*pre, None);
                assert_eq!(post.as_ref(), Some(&("after.sh".into(), "x".into())));
                assert!(matches!(**script, Task::Script { time_limit: 5, .. }));
            }
            t => panic!("{t:?}"),
        }
        for bad in [
            r#"{"schedules": [{"name": "x", "once": true, "verify": {}}]}"#,
            r#"{"schedules": [{"name": "x", "verify": {}, "backup": {}}]}"#,
            r#"{"schedules": [{"name": "x", "message": {"text": " "}}]}"#,
            r#"{"schedules": [{"name": "x", "system_script": {"script": "../x.sh"}}]}"#,
            r#"{"schedules": [{"name": "x", "start": "soon", "verify": {}}]}"#,
            r#"{"schedules": [{"name": "x", "sequence": {"database": "T", "script": "S", "account": "A"}}]}"#,
            r#"{"schedules": [{"name": "x", "sequence": {"pre_script": "a/b", "database": "T", "script": "S", "account": "A"}}]}"#,
            r#"{"schedules": [{"name": "x", "sequence": {"pre_script": "a.sh", "script": "S", "account": "A"}}]}"#,
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn system_script_runs_in_its_folder() {
        let dir = std::env::temp_dir().join(format!("bcsrv-sysscript-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        #[cfg(windows)]
        let (name, body) = ("s.cmd", "@echo %1 %2> out.txt\r\n@exit /b 3\r\n");
        #[cfg(not(windows))]
        let (name, body) = ("s.sh", "#!/bin/sh\necho \"$1 $2\" > out.txt\nexit 3\n");
        assert!(std::fs::write(dir.join(name), body).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(dir.join(name), std::fs::Permissions::from_mode(0o700));
        }
        assert_eq!(run_system(&dir, name, "a b", 0, false), Ok(3));
        let out = std::fs::read_to_string(dir.join("out.txt")).unwrap_or_default();
        assert_eq!(out.trim(), "a b");
        assert!(run_system(&dir, "../s.cmd", "", 0, false).is_err());
        assert!(run_system(&dir, "missing", "", 0, false).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn script_sequence() {
        let dir = std::env::temp_dir().join(format!("bcsrv-sequence-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        #[cfg(windows)]
        let script = |out: &str, code: u8| {
            (
                format!("{out}.cmd"),
                format!("@echo %1> {out}.txt\r\n@exit /b {code}\r\n"),
            )
        };
        #[cfg(not(windows))]
        let script = |out: &str, code: u8| {
            (
                format!("{out}.sh"),
                format!("#!/bin/sh\necho \"$1\" > {out}.txt\nexit {code}\n"),
            )
        };
        for (name, body) in [script("pre", 0), script("post", 0), script("bad", 1)] {
            assert!(std::fs::write(dir.join(&name), body).is_ok());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(
                    dir.join(&name),
                    std::fs::Permissions::from_mode(0o700),
                );
            }
        }
        let ext = if cfg!(windows) { "cmd" } else { "sh" };
        let file = |before: &str| {
            format!(
                r#"{{"schedules": [{{"name": "Seq", "sequence": {{"database": "Nope", "script": "S",
                "account": "a", "pre_script": "{before}.{ext}", "pre_parameter": "x",
                "post_script": "post.{ext}", "post_parameter": "y"}}}}]}}"#
            )
        };
        let list = parse(&file("pre")).unwrap_or_default();
        let Some(Task::Sequence { pre, script, post }) = list.first().map(|s| s.task.clone())
        else {
            panic!("not a sequence: {list:?}");
        };
        assert!(matches!(*script, Task::Script { .. }));
        assert_eq!(pre, Some((format!("pre.{ext}"), "x".into())));
        assert_eq!(post, Some((format!("post.{ext}"), "y".into())));
        assert!(parse(r#"{"schedules": [{"name": "S", "sequence": {"database": "D", "script": "S", "account": "a"}}]}"#).is_err());
        assert!(parse(r#"{"schedules": [{"name": "S", "sequence": {"database": "D", "script": "S", "account": "a", "pre_script": "../x"}}]}"#).is_err());

        let host = Arc::new(Host::default());
        let mut sched = Scheduler::new(host, None, None);
        sched.scripts_dir = Some(dir.clone());
        let read = |n: &str| std::fs::read_to_string(dir.join(n)).unwrap_or_default();
        // The FileMaker script's file is not hosted: the sequence fails,
        // but the post-processing script still runs.
        assert!(!sched.run(&list[0]));
        assert_eq!(read("pre.txt").trim(), "x");
        assert_eq!(read("post.txt").trim(), "y");
        // A failing pre-processing script stops the sequence.
        let _ = std::fs::remove_file(dir.join("post.txt"));
        let bad = parse(&file("bad")).unwrap_or_default();
        assert!(!sched.run(&bad[0]));
        assert!(!dir.join("post.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
