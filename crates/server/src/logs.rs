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

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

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

/// The 12 columns of `TopCallStats.log` (public Claris documentation).
pub const TOP_CALLS_HEADER: &str = "Timestamp\tStart Time\tEnd Time\tTotal Elapsed\tOperation\tTarget\tNetwork Bytes In\tNetwork Bytes Out\tElapsed Time\tWait Time\tI/O Time\tClient name";

/// The 9 columns of `ClientStats.log` (public Claris documentation).
pub const CLIENT_STATS_HEADER: &str = "Timestamp\tNetwork Bytes In\tNetwork Bytes Out\tRemote Calls\tRemote Calls In Progress\tElapsed Time\tWait Time\tI/O Time\tClient name";

/// Calls kept per interval in `TopCallStats.log`.
pub const TOP_CALLS: usize = 25;

/// One finished remote call of a FileMaker Pro client.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Call {
    /// Since the server started.
    pub start: Duration,
    pub elapsed: Duration,
    /// The GIOP operation (`Perform`, `Connect`…).
    pub operation: String,
    /// The files the session has open.
    pub target: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// `user (computer) [address]`.
    pub client: String,
    /// Spent waiting for a hosted file's lock, and writing to or reading
    /// from disk; [`Meter::end`] fills both.
    pub wait: Duration,
    pub io: Duration,
}

thread_local! {
    /// Wait and I/O time (µs) of the call running on this thread.
    static CALL_TIMES: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
}

/// Bytes read from and written to the hosted files since the last
/// sample.
static DISK_READ: AtomicU64 = AtomicU64::new(0);
static DISK_WRITTEN: AtomicU64 = AtomicU64::new(0);

/// Time spent waiting for a hosted file's lock, counted to the call
/// running on this thread.
pub fn waited(d: Duration) {
    CALL_TIMES.with(|c| {
        let (w, io) = c.get();
        c.set((w + d.as_micros() as u64, io));
    });
}

/// A hosted file read from (`written` false) or written to disk: its
/// bytes, and the time to the call running on this thread.
pub fn disk(d: Duration, bytes: u64, written: bool) {
    let total = if written { &DISK_WRITTEN } else { &DISK_READ };
    total.fetch_add(bytes, Relaxed);
    CALL_TIMES.with(|c| {
        let (w, io) = c.get();
        c.set((w, io + d.as_micros() as u64));
    });
}

/// A client's counts over an interval.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ClientCounts {
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub calls: u64,
    pub in_progress: u64,
    pub elapsed_us: u64,
    pub wait_us: u64,
    pub io_us: u64,
}

/// What one interval measured; [`Meter::take`] starts the next.
#[derive(Debug, Default)]
pub struct Sample {
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub calls: u64,
    pub in_progress: u64,
    pub elapsed_us: u64,
    pub wait_us: u64,
    pub io_us: u64,
    pub disk_read: u64,
    pub disk_written: u64,
    /// The longest calls, longest first.
    pub top: Vec<Call>,
    pub clients: BTreeMap<String, ClientCounts>,
}

/// Counters of FileMaker Pro's remote calls on port 5003, for
/// `Stats.log`, `TopCallStats.log` and `ClientStats.log`: bytes, calls,
/// and per call its elapsed time, the time it waited for a hosted file's
/// lock and the time it spent writing or reading the file on disk.
pub struct Meter {
    pub started: Instant,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    calls: AtomicU64,
    in_progress: AtomicU64,
    elapsed_us: AtomicU64,
    wait_us: AtomicU64,
    io_us: AtomicU64,
    top: Mutex<Vec<Call>>,
    clients: Mutex<BTreeMap<String, ClientCounts>>,
}

impl Default for Meter {
    fn default() -> Self {
        Meter {
            started: Instant::now(),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            calls: AtomicU64::new(0),
            in_progress: AtomicU64::new(0),
            elapsed_us: AtomicU64::new(0),
            wait_us: AtomicU64::new(0),
            io_us: AtomicU64::new(0),
            top: Mutex::default(),
            clients: Mutex::default(),
        }
    }
}

impl Meter {
    /// A call of `client` starts, on this thread.
    pub fn begin(&self, client: &str) {
        CALL_TIMES.with(|c| c.set((0, 0)));
        self.in_progress.fetch_add(1, Relaxed);
        if let Ok(mut c) = self.clients.lock() {
            c.entry(client.to_string()).or_default().in_progress += 1;
        }
    }

    /// A call ends; `begun_as` is the client name given to [`Meter::begin`]
    /// (a login may have named the user since). On the thread that
    /// began it: the wait and I/O time it counted are its own.
    pub fn end(&self, begun_as: &str, mut call: Call) {
        let (wait, io) = CALL_TIMES.with(|c| c.replace((0, 0)));
        call.wait = Duration::from_micros(wait);
        call.io = Duration::from_micros(io);
        self.wait_us.fetch_add(wait, Relaxed);
        self.io_us.fetch_add(io, Relaxed);
        let us = call.elapsed.as_micros() as u64;
        self.in_progress.fetch_sub(1, Relaxed);
        self.bytes_in.fetch_add(call.bytes_in, Relaxed);
        self.bytes_out.fetch_add(call.bytes_out, Relaxed);
        self.calls.fetch_add(1, Relaxed);
        self.elapsed_us.fetch_add(us, Relaxed);
        if let Ok(mut c) = self.clients.lock() {
            if let Some(b) = c.get_mut(begun_as) {
                b.in_progress = b.in_progress.saturating_sub(1);
            }
            let e = c.entry(call.client.clone()).or_default();
            e.bytes_in += call.bytes_in;
            e.bytes_out += call.bytes_out;
            e.calls += 1;
            e.elapsed_us += us;
            e.wait_us += wait;
            e.io_us += io;
        }
        if let Ok(mut t) = self.top.lock() {
            if t.len() < TOP_CALLS {
                t.push(call);
            } else if let Some(min) = t
                .iter_mut()
                .min_by_key(|c| c.elapsed)
                .filter(|m| m.elapsed < call.elapsed)
            {
                *min = call;
            }
        }
    }

    /// The interval's counts; they start again from 0 (calls in
    /// progress stay counted).
    pub fn take(&self) -> Sample {
        let mut top = self
            .top
            .lock()
            .map(|mut t| std::mem::take(&mut *t))
            .unwrap_or_default();
        top.sort_by_key(|a| std::cmp::Reverse(a.elapsed));
        let clients = self
            .clients
            .lock()
            .map(|mut c| {
                let out = c.clone();
                // Clients with a call in progress stay, at 0.
                c.retain(|_, v| v.in_progress > 0);
                for v in c.values_mut() {
                    *v = ClientCounts {
                        in_progress: v.in_progress,
                        ..ClientCounts::default()
                    };
                }
                out
            })
            .unwrap_or_default();
        Sample {
            bytes_in: self.bytes_in.swap(0, Relaxed),
            bytes_out: self.bytes_out.swap(0, Relaxed),
            calls: self.calls.swap(0, Relaxed),
            in_progress: self.in_progress.load(Relaxed),
            elapsed_us: self.elapsed_us.swap(0, Relaxed),
            wait_us: self.wait_us.swap(0, Relaxed),
            io_us: self.io_us.swap(0, Relaxed),
            disk_read: DISK_READ.swap(0, Relaxed),
            disk_written: DISK_WRITTEN.swap(0, Relaxed),
            top,
            clients,
        }
    }
}

/// One `Stats.log` sample over `secs` seconds: network and disk KB/s,
/// cache, FileMaker Pro clients, open databases, remote calls per second
/// and in progress, elapsed, wait and I/O time per call (µs). The hosted
/// files are held in memory whole and every commit is written before its
/// reply: cache hit 100 %, cache unsaved 0 %. No ODBC/JDBC, WebDirect,
/// Custom Web Publishing or FileMaker Go clients are told apart: 0.
pub fn stats_line(
    t: SystemTime,
    offset: i64,
    secs: f64,
    pro_clients: usize,
    open_dbs: usize,
    m: &Sample,
) -> String {
    let secs = secs.max(1.0);
    let per_call = |us: u64| us.checked_div(m.calls).unwrap_or(0);
    let mut cols = vec!["0".to_string(); 18];
    cols[0] = stamp(t, offset);
    let kbs = |b: u64| format!("{}", (b as f64 / 1024.0 / secs).round() as u64);
    cols[1] = kbs(m.bytes_in);
    cols[2] = kbs(m.bytes_out);
    cols[3] = kbs(m.disk_read);
    cols[4] = kbs(m.disk_written);
    cols[5] = "100".into();
    cols[7] = pro_clients.to_string();
    cols[8] = open_dbs.to_string();
    cols[12] = format!("{}", (m.calls as f64 / secs).round() as u64);
    cols[13] = m.in_progress.to_string();
    cols[14] = per_call(m.elapsed_us).to_string();
    cols[15] = per_call(m.wait_us).to_string();
    cols[16] = per_call(m.io_us).to_string();
    cols.join("\t")
}

/// `TopCallStats.log` lines of a sample.
pub fn top_call_lines(t: SystemTime, offset: i64, m: &Sample) -> Vec<String> {
    let ts = stamp(t, offset);
    let secs = |d: Duration| format!("{}.{:06}", d.as_secs(), d.subsec_micros());
    m.top
        .iter()
        .map(|c| {
            let us = c.elapsed.as_micros().to_string();
            [
                ts.clone(),
                secs(c.start),
                secs(c.start + c.elapsed),
                us.clone(),
                c.operation.clone(),
                c.target.clone(),
                c.bytes_in.to_string(),
                c.bytes_out.to_string(),
                us,
                c.wait.as_micros().to_string(),
                c.io.as_micros().to_string(),
                c.client.clone(),
            ]
            .map(|f| f.replace(['\t', '\r', '\n'], " "))
            .join("\t")
        })
        .collect()
}

/// `ClientStats.log` lines of a sample: one per client with a call.
pub fn client_lines(t: SystemTime, offset: i64, m: &Sample) -> Vec<String> {
    let ts = stamp(t, offset);
    m.clients
        .iter()
        .filter(|(_, c)| c.calls > 0 || c.in_progress > 0)
        .map(|(name, c)| {
            [
                ts.clone(),
                c.bytes_in.to_string(),
                c.bytes_out.to_string(),
                c.calls.to_string(),
                c.in_progress.to_string(),
                c.elapsed_us.to_string(),
                c.wait_us.to_string(),
                c.io_us.to_string(),
                name.replace(['\t', '\r', '\n'], " "),
            ]
            .join("\t")
        })
        .collect()
}

/// Writes a sample every `every` while the server runs: `Stats.log`
/// when `stats`, `TopCallStats.log` when `top`, `ClientStats.log` when
/// `clients`.
pub fn spawn_stats(
    cfg: std::sync::Arc<crate::Config>,
    every: Duration,
    stats: bool,
    top: bool,
    clients: bool,
) {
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
            let m = cfg.meter.take();
            let (now, offset) = (SystemTime::now(), ::calc::functions::utc_offset_secs());
            if stats {
                let l = stats_line(now, offset, every.as_secs_f64(), pro, open, &m);
                logs.append("Stats.log", Some(STATS_HEADER), &l);
            }
            if top {
                for l in top_call_lines(now, offset, &m) {
                    logs.append("TopCallStats.log", Some(TOP_CALLS_HEADER), &l);
                }
            }
            if clients {
                for l in client_lines(now, offset, &m) {
                    logs.append("ClientStats.log", Some(CLIENT_STATS_HEADER), &l);
                }
            }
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
        assert_eq!(TOP_CALLS_HEADER.split('\t').count(), 12);
        assert_eq!(CLIENT_STATS_HEADER.split('\t').count(), 9);
        let meter = Meter::default();
        let call = |ms: u64, who: &str| Call {
            start: Duration::from_millis(1500),
            elapsed: Duration::from_millis(ms),
            operation: "Perform".into(),
            target: "Test.fmp12".into(),
            bytes_in: 2048,
            bytes_out: 10240,
            client: who.into(),
            ..Call::default()
        };
        // 30 calls: the 25 longest are kept, longest first. Each waits
        // 2 ms for a lock and writes 1 MB to disk in 3 ms; what the thread
        // counted before the call began is not the call's.
        waited(Duration::from_secs(9));
        for ms in 1..=30 {
            meter.begin("ann");
            waited(Duration::from_millis(2));
            disk(Duration::from_millis(3), 1 << 20, true);
            meter.end("ann", call(ms, "ann (PC1) [10.0.0.5]"));
        }
        disk(Duration::from_millis(1), 10 << 20, false);
        meter.begin("bob");
        let m = meter.take();
        assert_eq!((m.calls, m.in_progress), (30, 1));
        assert_eq!(m.top.len(), TOP_CALLS);
        assert_eq!(m.top[0].elapsed, Duration::from_millis(30));
        assert_eq!(m.top[24].elapsed, Duration::from_millis(6));
        let l = stats_line(at(0, 0), 0, 10.0, 3, 2, &m);
        let c: Vec<&str> = l.split('\t').collect();
        assert_eq!(c.len(), 18);
        // 30 × 2 KB in, 30 × 10 KB out over 10 s; 3 calls/s; 15.5 ms each.
        assert_eq!((c[1], c[2], c[7], c[8]), ("6", "30", "3", "2"));
        assert_eq!((c[12], c[13], c[14]), ("3", "1", "15500"));
        // 10 MB read, 30 MB written over 10 s; 2 ms wait, 3 ms I/O each.
        // (Other tests may write files meanwhile: at least.)
        let n = |i: usize| c[i].parse::<u64>().unwrap_or(0);
        assert!(n(3) >= 1024 && n(4) >= 3072, "{l}");
        assert_eq!((c[5], c[6]), ("100", "0"));
        assert_eq!((c[15], c[16]), ("2000", "3000"));
        let top = top_call_lines(at(0, 0), 0, &m);
        let f: Vec<&str> = top[0].split('\t').collect();
        assert_eq!(f.len(), 12);
        assert_eq!(
            &f[1..9],
            [
                "1.500000",
                "1.530000",
                "30000",
                "Perform",
                "Test.fmp12",
                "2048",
                "10240",
                "30000"
            ]
        );
        assert_eq!((f[9], f[10]), ("2000", "3000"));
        assert_eq!(f[11], "ann (PC1) [10.0.0.5]");
        let cl = client_lines(at(0, 0), 0, &m);
        assert_eq!(cl.len(), 2, "{cl:?}");
        let ann: Vec<&str> = cl[0].split('\t').collect();
        assert_eq!(ann.len(), 9);
        assert_eq!(
            &ann[1..8],
            ["61440", "307200", "30", "0", "465000", "60000", "90000"]
        );
        assert!(cl[1].ends_with("\t1\t0\t0\t0\tbob"), "{}", cl[1]);
        // The next interval starts from 0; bob's call is still running.
        let m = meter.take();
        assert_eq!((m.calls, m.in_progress, m.top.len()), (0, 1, 0));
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
