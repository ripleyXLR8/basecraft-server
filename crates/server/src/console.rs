//! The server console on standard input: hosted file actions (HOST-01),
//! backups and schedules (HOST-02, HOST-03).

use std::sync::Arc;

use crate::Config;
use crate::hosting::{Action, FileState, Hosted};
use crate::schedule::{Start, event};

const HELP: &str = "commands: list | open|close|pause|resume FILE|all | rescan \
                    | backup | cancel | run SCHEDULE | reload | quit";

/// Runs one console line; the text to show.
pub fn command(cfg: &Arc<Config>, line: &str) -> String {
    let line = line.trim();
    let (verb, arg) = line
        .split_once(' ')
        .map_or((line, ""), |(a, b)| (a, b.trim()));
    let action = match verb {
        "open" => Some(Action::Open),
        "close" => Some(Action::Close),
        "pause" => Some(Action::Pause),
        "resume" => Some(Action::Resume),
        _ => None,
    };
    if let Some(action) = action {
        if arg.is_empty() {
            return HELP.into();
        }
        let files: Vec<&Hosted> = if arg.eq_ignore_ascii_case("all") {
            cfg.host.files.iter().filter(|f| !removed(f)).collect()
        } else {
            cfg.host.by_name(arg).into_iter().collect()
        };
        if files.is_empty() {
            return format!("no database {arg:?}");
        }
        let out: Vec<String> = files
            .into_iter()
            .map(|f| {
                let done = match action {
                    Action::Close => crate::admin::close(cfg, f),
                    Action::Open => cfg.host.open_file(f).is_some(),
                    a => f.act(a).is_some(),
                };
                let state = state(f.state());
                match done {
                    true => format!("{}: {state}", f.name),
                    false => format!("{}: not possible, {state}", f.name),
                }
            })
            .collect();
        return out.join("\n");
    }
    let sched = cfg.scheduler.as_ref();
    match (verb, arg) {
        ("", _) => String::new(),
        ("list", "") => cfg
            .host
            .files
            .iter()
            .filter(|f| !removed(f))
            .map(|f| format!("{}\t{}\t{}", f.name, state(f.state()), f.dir.display()))
            .collect::<Vec<_>>()
            .join("\n"),
        ("rescan", "") => {
            let new = cfg.host.rescan();
            format!("{} new database(s) {new:?}", new.len())
        }
        ("cancel", "") => match cfg.host.cancel_backup() {
            true => "cancelling the running backup".into(),
            false => "no backup is running".into(),
        },
        ("backup", "") => match sched {
            None => "no backup folder: start with --backups DIR".into(),
            Some(s) => {
                // On its own thread, so `cancel` can be typed meanwhile.
                let s = s.clone();
                std::thread::spawn(move || {
                    match s.backup_now(&[], crate::backup::Options::default(), None) {
                        Ok(r) => event(
                            "Information",
                            0,
                            &format!("Backup: {} file(s) to {}.", r.files.len(), r.dir.display()),
                        ),
                        Err(e) => event("Error", 0, &format!("Backup: {e}")),
                    }
                });
                "backup started".into()
            }
        },
        ("run", name) if !name.is_empty() => match sched {
            Some(s) => match s.start_named(name) {
                Start::Started => format!("schedule {name:?} started"),
                Start::StillRunning => format!("schedule {name:?} is already running"),
                Start::Missing => format!("no schedule {name:?}"),
            },
            None => format!("no schedule {name:?}"),
        },
        // The process ends after the stop events (spawn's loop).
        ("quit", "") => {
            crate::admin::stop_server(cfg);
            QUIT.into()
        }
        ("reload", "") => {
            if let Some(s) = sched {
                s.reload();
            }
            String::new()
        }
        _ => HELP.into(),
    }
}

fn removed(f: &Hosted) -> bool {
    f.removed.load(std::sync::atomic::Ordering::Relaxed)
}

fn state(s: FileState) -> &'static str {
    match s {
        FileState::Open => "open",
        FileState::Paused => "paused",
        FileState::Closed => "closed",
    }
}

const QUIT: &str = "server stopped";

/// Reads console lines until standard input ends; `quit` ends the
/// process once the files are closed.
pub fn spawn(cfg: Arc<Config>) {
    std::thread::spawn(move || {
        for line in std::io::stdin().lines() {
            let Ok(line) = line else { break };
            let out = command(&cfg, &line);
            if !out.is_empty() {
                eprintln!("{out}");
            }
            if out == QUIT {
                std::process::exit(0);
            }
        }
    });
}
