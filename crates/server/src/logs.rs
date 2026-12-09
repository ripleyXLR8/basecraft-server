//! The server's log files (ADM-03, docs/admin/logs.md), in the layout of
//! FileMaker Server's, from protocol captures and the public Claris
//! documentation: `Event.log` and `Access.log` (five tab-separated fields:
//! local time with milliseconds and UTC offset, level, event number, host
//! name, message) and `Stats.log` (a header line, then one sample per
//! interval). A file past the size limit is renamed `<name>-old.log`,
//! replacing the previous one, and a new file is started.
//!
//! Every line also goes to standard error. Without a logs folder
//! (`server.logs` in the settings, `--logs`) only standard error is used.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use crate::schedule::LocalTime;

pub const INFO: &str = "Information";
pub const WARNING: &str = "Warning";
pub const ERROR: &str = "Error";

/// A logs folder and its size limit per file.
pub struct Logs {
    pub dir: PathBuf,
    pub max: u64,
    one: Mutex<()>,
}

static LOGS: OnceLock<Logs> = OnceLock::new();

/// Sets the server's logs folder (once, at start).
pub fn init(dir: &Path, max: u64) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let _ = LOGS.set(Logs::new(dir, max));
    Ok(())
}

impl Logs {
    pub fn new(dir: &Path, max: u64) -> Logs {
        Logs {
            dir: dir.to_path_buf(),
            max,
            one: Mutex::new(()),
        }
    }

    /// Appends `line` to `name`; `header` starts each new file.
    pub fn append(&self, name: &str, header: Option<&str>, line: &str) {
        let _one = self.one.lock();
        let path = self.dir.join(name);
        let len = std::fs::metadata(&path).map_or(0, |m| m.len());
        if len > 0 && len + line.len() as u64 + 1 > self.max {
            let old = self.dir.join(name.replace(".log", "-old.log"));
            let _ = std::fs::remove_file(&old);
            let _ = std::fs::rename(&path, &old);
        }
        let fresh = !path.exists();
        let r = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .and_then(|mut f| {
                if fresh && let Some(h) = header {
                    writeln!(f, "{h}")?;
                }
                writeln!(f, "{line}")
            });
        if let Err(e) = r {
            eprintln!("log {}: {e}", path.display());
        }
    }
}

/// The host name of field 4.
pub fn host_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_default()
}

/// `YYYY-MM-DD HH:MM:SS.mmm ±HHMM` of `t`, `offset` seconds from UTC.
pub fn stamp(t: SystemTime, offset: i64) -> String {
    let d = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    let secs = d.as_secs() as i64;
    let l = LocalTime::from_secs(secs + offset);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03} {}{:02}{:02}",
        l.year,
        l.month,
        l.day,
        l.minute / 60,
        l.minute % 60,
        (secs + offset).rem_euclid(60),
        d.subsec_millis(),
        if offset < 0 { '-' } else { '+' },
        offset.abs() / 3600,
        offset.abs() % 3600 / 60,
    )
}

/// One `Event.log` or `Access.log` line.
pub fn line(t: SystemTime, offset: i64, level: &str, id: u32, host: &str, message: &str) -> String {
    // A field never holds a tab or a line break.
    let clean = |s: &str| s.replace(['\t', '\r', '\n'], " ");
    format!(
        "{}\t{level}\t{id}\t{}\t{}",
        stamp(t, offset),
        clean(host),
        clean(message)
    )
}

fn write(file: &str, level: &str, id: u32, message: &str) {
    let l = line(
        SystemTime::now(),
        ::calc::functions::utc_offset_secs(),
        level,
        id,
        &host_name(),
        message,
    );
    eprintln!("{l}");
    if let Some(logs) = LOGS.get() {
        logs.append(file, None, &l);
    }
}

/// An `Event.log` event. Number 0: an event FileMaker Server's number is
/// not known for.
pub fn event(level: &str, id: u32, message: &str) {
    write("Event.log", level, id, message);
}

/// An `Access.log` event (always at the information level).
pub fn access(id: u32, message: &str) {
    write("Access.log", INFO, id, message);
}

/// A client as the access events name it: `user (computer) [address]`.
pub fn client(user: &str, machine: &str, peer: &str) -> String {
    let ip = peer.rsplit_once(':').map_or(peer, |(ip, _)| ip);
    format!("{user} ({machine}) [{ip}]")
}

/// The 18 columns of `Stats.log`, in the public documentation's order.
pub const STATS_HEADER: &str = "Timestamp\tNetwork KB/sec In\tNetwork KB/sec Out\tDisk KB/sec Read\tDisk KB/sec Written\tCache Hit %\tCache Unsaved %\tPro Clients\tOpen Databases\tODBC/JDBC Clients\tFileMaker WebDirect Clients\tCustom Web Publishing Clients\tRemote Calls/sec\tRemote Calls In Progress\tElapsed Time/call\tWait Time/call\tI/O Time/call\tGo Clients";

/// One `Stats.log` sample: what basecraft-server counts (FileMaker Pro
/// clients and open databases); the other columns are 0.
pub fn stats_line(t: SystemTime, offset: i64, pro_clients: usize, open_dbs: usize) -> String {
    let mut cols = vec!["0".to_string(); 18];
    cols[0] = stamp(t, offset);
    cols[5] = "100".into();
    cols[7] = pro_clients.to_string();
    cols[8] = open_dbs.to_string();
    cols.join("\t")
}

/// Writes a `Stats.log` sample every `every` while the server runs.
// ponytail: only clients and open databases are measured; network, disk
// and call times need counters in the session loop.
pub fn spawn_stats(cfg: std::sync::Arc<crate::Config>, every: Duration) {
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(every);
            let Some(logs) = LOGS.get() else { return };
            let open = cfg
                .host
                .files
                .iter()
                .filter(|f| f.state() != crate::hosting::FileState::Closed)
                .count();
            let pro = cfg.live.lock().map_or(0, |l| l.len());
            let l = stats_line(
                SystemTime::now(),
                ::calc::functions::utc_offset_secs(),
                pro,
                open,
            );
            logs.append("Stats.log", Some(STATS_HEADER), &l);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: u64, ms: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_millis(secs * 1000 + ms)
    }

    #[test]
    fn event_line_layout() {
        // 2026-11-30 10:25:07.042 UTC, shown at +01:00 and -05:30.
        let t = at(1_796_034_307, 42);
        let l = line(t, 3600, INFO, 184, "srv", "Database \"A\tB\" opened.");
        let f: Vec<&str> = l.split('\t').collect();
        assert_eq!(f.len(), 5, "{l}");
        assert_eq!(f[0], "2026-11-30 11:25:07.042 +0100");
        assert_eq!((f[1], f[2], f[3]), ("Information", "184", "srv"));
        assert_eq!(f[4], "Database \"A B\" opened.");
        assert_eq!(stamp(t, -19800), "2026-11-30 04:55:07.042 -0530");
        assert_eq!(
            client("ann", "PC1", "10.0.0.5:51234"),
            "ann (PC1) [10.0.0.5]"
        );
    }

    #[test]
    fn stats_columns() {
        assert_eq!(STATS_HEADER.split('\t').count(), 18);
        let l = stats_line(at(0, 0), 0, 3, 2);
        let c: Vec<&str> = l.split('\t').collect();
        assert_eq!(c.len(), 18);
        assert_eq!((c[7], c[8]), ("3", "2"));
    }

    #[test]
    fn rotation() {
        let dir = std::env::temp_dir().join(format!("bcsrv-logs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let logs = Logs::new(&dir, 100);
        for i in 0..5 {
            logs.append("Stats.log", Some("H"), &format!("line {i:030}"));
        }
        let read = |n: &str| std::fs::read_to_string(dir.join(n)).unwrap_or_default();
        // Header 2 + lines of 36: lines 0-1, then 2-3 rotated out, 4 kept.
        let now = read("Stats.log");
        let old = read("Stats-old.log");
        assert!(
            now.starts_with("H\n") && !now.contains(&format!("{:030}", 3)),
            "{now}"
        );
        assert!(now.ends_with(&format!("line {:030}\n", 4)), "{now}");
        assert!(
            old.starts_with("H\n") && old.contains(&format!("{:030}", 3)),
            "{old}"
        );
        assert!(std::fs::metadata(dir.join("Stats.log")).map_or(0, |m| m.len()) <= 100);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
