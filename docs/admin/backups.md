# Backups and schedules (HOST-02, HOST-03)

What FileMaker Server 26 does, from the public Claris documentation and a running FileMaker Server's log and folders; then what basecraft-server does.

## 1. What FileMaker Server does

### 1.1 Backups

- **While files stay open.** Hosting pauses briefly while a backup syncs with the hosted file; clients then carry on. The backup is a copy of the file as of that moment.
- **Folder.** A default backup folder (`Data/Backups/` on Linux; the log says `Default backup location: …` at start, event 434). Each backup schedule may name its own folder. The backup folder and the database folder may not contain each other.
- **Runs.** Each run is a folder of its own. A run in progress carries an `_InProgress` suffix; a cancelled run that is kept is marked `Canceled`.
- **Keep N.** A schedule keeps at most N runs; older ones are deleted. The daily automatic backup keeps 7; on-demand backups ("Back Up Now") are kept until deleted.
- **Unchanged files.** A file that has not changed since the schedule's last run is not copied again: the new run holds a hard link to the previous copy.
- **Verify.** Optionally, a consistency check of each backup file after the copy. It can make a backup much slower.
- **Clone.** Optionally, a clone of each backed-up file: tables, layouts, scripts and field definitions without records, for instance to import data from a damaged file into.
- **Advice.** Never use other backup software on hosted files; never work on a file in the backup folder, copy it first.

### 1.2 Progressive backups

- The server makes one full copy of each hosted file, then copies only the changes.
- It keeps two copies: a timestamped one, brought up to date at each interval (in minutes, set on the Folders tab), and an in-progress one that collects the changes in between.
- Changing the progressive backup settings means a new full copy of every file. Its folder, like the backup folder, may not contain the database folder or be inside it.
- Progressive backup times are in UTC, so time zone and daylight saving changes do not affect them.
- It is off by default (`Progressive backup is disabled.`, event 779 at start).

### 1.3 Schedules

- **Kinds.** Backups, FileMaker scripts of hosted files, system scripts, script sequences, database verification, messages.
- **Times.** A schedule runs once, daily, weekly on chosen days, or every N minutes or hours between a start and an end time.
- **State.** A new schedule is enabled if its next run time is valid; schedules can be disabled, duplicated, renamed, edited, deleted, saved to a file and loaded from one, and any schedule can be run at once ("Run Now").
- **Script schedules.** Run a script of a hosted file as an account, with an optional parameter, and a time limit with the choice to abort the schedule when the limit is reached or the server stops.
- **Status.** While a schedule runs, its status reads "Running", then "Succeeded" or "Failed"; the details go to `Event.log`.
- **E-mail.** A schedule may "Send email notification" to a list of addresses (separated by commas): they are told of every run, completed or failed. The server's own notification settings (SMTP server, port, authentication, SSL on port 465 or TLS with STARTTLS on port 587, user, password, From, Reply-To and To addresses, Errors only / Errors and warnings) are shared by every schedule; when they are on, a failed schedule sends a second message to the server's To addresses.

### 1.4 Event log

A line of `Event.log` holds the local time with its UTC offset, the level (`Information`, `Warning`, `Error`), an event id, the host name and the message, separated by tabs. Events seen on a fresh FileMaker Server 26:

| Id | Message |
|---|---|
| 10 | `Schedule "FMS" created by "".` (the daily backup made at installation) |
| 126 | `Schedule "FMS" scheduled for 12/05/2026 12:00 AM.` (at each start) |
| 434 | `Default backup location: filelinux:/opt/FileMaker/FileMaker Server/Data/Backups/` |
| 472 | `Server scheduling enabled.` |
| 779 | `Progressive backup is disabled.` |

The ids of a backup run and of a script schedule's end were not captured.

## 2. Backups in basecraft-server

A run of schedule (or label) `Daily` writes into the backup folder:

```
Daily_2026-12-04_0000_InProgress/   while it runs, then renamed:
Daily_2026-12-04_0000/
    Test.fmp12                      the hosted file as of its last commit
    RC_Data_FMS/Test/...            its external container files, if any
    Clones/Test.fmp12               with "clone": no records
```

- The date and time are local, to the minute. A second run in the same minute gets `_2`, then `_3`.
- Each file is copied while its store lock is held: a commit waits for the copy, and no commit is half in it. The external container folder is copied under the same lock.
- A file unchanged since the schedule's last run is a hard link to the previous copy, when the file system has hard links.
- Closed files are skipped; paused ones are backed up.
- **Verify** reads each copy back from the backup folder, opens it with BaseCraft's `fmp12` reader and runs BaseCraft's consistency check (`fmstore::recover::check`). A copy that fails is logged as an error and the run is marked failed; the copy is kept, and no older run is removed.
- **Clone** is BaseCraft's "Save a Copy As › clone" of the copy. If the clone cannot be made the run is marked failed; the copy stays.
- **Keep N** (`0` keeps them all): after a run whose copies are all good, only the N newest runs of that label stay (by the time their folder was written). The copies, container files and clones included, are flushed to the disk first, and the run just made is never removed. An older run that holds the newest copy of a file missing from the runs kept (a closed file, one no longer hosted or no longer in the schedule) stays too, beyond N, until that file is backed up again; delete it by hand if the file is gone for good. With `verify`, a damaged copy does not count as that copy. A run with a damaged copy removes nothing: as long as a file fails its check, runs add up. Without `verify` a damaged copy is not noticed.
- A run that finds no open file to copy (the server stopped, the schedule's only file closed) fails with "no open databases to back up", makes no folder and removes nothing. The same holds for progressive backups.
- `_InProgress` folders of the same label begun two days ago or more, by the date in their names, were left by a crash: the next run of the server removes them (not the command line). A more recent one is left alone: another process may still be writing it.

**What a run may write or delete.** Everything stays inside the backup folder:
- a label is a single folder name (letters, digits, space, `-`, `_`, `.`; no separator, not starting with a dot);
- the backup folder and the database folder may not contain each other;
- rotation only removes folders directly in the backup folder whose name is `<label>_<YYYY-MM-DD>_<HHMM>` or that plus `_n`, and never a link.

### 2.1 Command line

On the files of a database folder as they are on disk (the server stopped, or files it does not host):

```
basecraft-server backup --databases DIR --to DIR [--name Backup] [--keep N] [--verify] [--clone]
```

It prints the run's folder; the exit status is 1 if a copy fails the check.

### 2.2 In the server

```
basecraft-server --databases DIR --backups DIR [--schedules FILE]
```

- `--backups` is the default backup folder.
- The server reads commands on its standard input (its console):
  - `backup`: an on-demand backup of every hosted file, label `Backup`, all runs kept (no backup schedule may be named `Backup` or `Progressive`);
  - `run NAME`: starts schedule `NAME` at once, enabled or not;
  - `reload`: reads the schedule file again (it is also read again whenever it changes).
- Checked with FileMaker Pro 26: a `backup` typed while a client had a record open with uncommitted typing, then committed it, gave a copy that FileMaker Pro opens, with the record as last committed; an every-minute backup schedule kept running while the client edited.

## 3. Schedule file

JSON, given with `--schedules`:

```json
{
  "schedules": [
    { "name": "Daily", "at": "00:00",
      "backup": { "keep": 7, "verify": true } },

    { "name": "Office hours", "days": ["Mon", "Tue", "Wed", "Thu", "Fri"],
      "at": "08:00", "until": "18:00", "every_minutes": 60,
      "backup": { "to": "D:/Backups", "databases": ["Contacts"], "keep": 24, "clone": true } },

    { "name": "Nightly clean-up", "enabled": false, "at": "02:30",
      "script": { "database": "Contacts", "script": "Clean up", "parameter": "",
                  "account": "Admin", "password": "…",
                  "time_limit_minutes": 30, "abort": true } }
  ]
}
```

| Key | Meaning |
|---|---|
| `name` | Unique. For a backup schedule, also the name of its runs' folders. |
| `enabled` | `true` by default. A disabled schedule still runs with `run NAME`. |
| `at` | `HH:MM`, local time: the time of a daily or weekly run, the first one with `every_minutes`. Default `00:00`. |
| `days` | Days it runs (`Sun` … `Sat`, or the full names); every day by default. Weekly = a few days. |
| `every_minutes` | 1 to 1440: repeat from `at` to `until` (default `23:59`), which is not before `at`: a window that passes midnight takes two schedules. The Admin API refuses such a schedule, and one written by hand is left out with an error in the log (what FileMaker Server does: to verify). |
| `backup.to` | The backup folder; the server's `--backups` by default. A FileMaker path (`filewin:/D:/Backups/`, `filelinux:/opt/Backups/`) is accepted too. |
| `backup.databases` | Files to back up, with or without `.fmp12`; all hosted files by default. |
| `backup.keep`, `verify`, `clone` | §2. |
| `script.database`, `script` | The hosted file and the script's name. |
| `script.parameter` | `Get ( ScriptParameter )`. |
| `script.account`, `password` | The account the script runs as, as in a client's login. Keep the file readable by the server's user only. |
| `script.time_limit_minutes` | 0: none. |
| `script.abort` | With a time limit: a run past it is aborted and its changes are not saved. |
| `start`, `end` | `YYYY-MM-DD`: the first and last day the schedule may run. |
| `once` | `true`: runs on `start` only, at `at` (`days` is ignored). |
| `every_days` | 1 to 999: every N days from `start`, which it needs (FileMaker Server's "every N days"). |
| `verify.databases` | A verify schedule: the files to check (all hosted files by default), §3.2. |
| `message.text`, `message.databases` | A message schedule, §3.3. |
| `system_script.script`, `parameter`, `time_limit_minutes`, `abort` | A system-script schedule, §3.4. |
| `sequence.pre_script`, `pre_parameter`, `database`, `script`, `parameter`, `account`, `password`, `post_script`, `post_parameter`, `time_limit_minutes`, `abort` | A script sequence, §3.5. |
| `send_email` | Addresses told of every run (a list, or text separated by commas), §3.6. Admin API `sendEmail`. |

A schedule has exactly one of `backup`, `script`, `verify`, `message`, `system_script` and `sequence`.

Each schedule runs at most once in a minute. If the scheduler missed minutes (a long task, the computer asleep), each schedule due in them runs once when it wakes; runs missed while the server was stopped are not made up. Each schedule runs on its own thread, so a long script does not hold up a backup; a schedule still running when it is due again is skipped, with a warning. Backups wait for each other, and so do scripts of one file.

A schedule with a wrong entry (an unknown date, a number written as text…) is left out, with an error in the log; the others run. A file that is not JSON, or has no `schedules` list, is refused as a whole: the server does not start with it, and a running server logs an error and keeps the schedules it has.

**Clock changes.** Times are local. When daylight saving starts, a schedule due in the missing hour runs once, right after it. When it ends, repeating schedules run in both passes of the repeated hour, daily ones once. When the clock goes back by more than an hour, every schedule goes on from the new time, with a warning in the log.

### 3.1 Script schedules

The script runs like Perform Script on Server ([scripts.md](../protocol/scripts.md)): in a session of its own, logged in with the schedule's account, from the layout of File Options › "Switch to layout" (else the file's first layout), with the steps FileMaker Server does not run returning error 3. The records it changes are saved and announced to every client of the file, which refresh as after another user's commit. A record another user has open is not overwritten: nothing is saved and the run fails with error 301. A wrong password or a missing script fails the run.

Checked with FileMaker Pro 26: run while the client had the script's record open, the schedule failed with 301 and saved nothing; run again after the commit, it saved its new and edited records and the client's window showed them at once.

With `abort`, a run past its time limit ends before its next step and its changes are not saved; a single long step still goes to its end. Without it the run goes on and a warning is logged when it ends. The time spent waiting for another script of the file does not count. Closing the file ends the run too. A step's errors are logged one by one ([scripts.md](../protocol/scripts.md) §5).

### 3.2 Verify schedules

Each open or paused file named (all by default) is read under its store lock, so no commit is half in it, and goes through BaseCraft's consistency check, as a backup's verify does. Files stay open: FileMaker Server closes a file to verify it and opens it again, and can send its clients a message first. Each file's result is logged; the run fails if one fails.

### 3.3 Message schedules

The message is logged with the number of FileMaker Pro sessions of the files named (all by default). It is not shown in FileMaker Pro: how FileMaker Server delivers a message to a client was not captured.

### 3.4 System-script schedules

```
basecraft-server --databases DIR --schedules FILE --scripts-dir DIR
```

`script` is a file name in the folder given by `--scripts-dir` (FileMaker Server's `Scripts` folder): no folder part, not starting with a dot. The program runs directly, without a shell, in that folder, with `parameter` split at white space as its arguments, and with the server's user. A run succeeds when the program exits with 0. With `time_limit_minutes` and `abort`, a program still running past the limit is stopped. Without `--scripts-dir` the run fails. Running as another user (FileMaker Server's "Run as user") is not supported.

### 3.5 Script sequences

```json
{ "name": "Nightly import", "at": "02:00",
  "sequence": { "pre_script": "fetch.sh", "pre_parameter": "-q",
                "database": "Contacts", "script": "Import", "account": "Admin", "password": "…",
                "post_script": "notify.sh", "post_parameter": "",
                "time_limit_minutes": 30, "abort": true } }
```

FileMaker Server's script sequence (public Claris documentation; the Admin API's `scriptSequenceType`): a system script before the FileMaker script (pre-processing), the FileMaker script, then a system script after it (post-processing).

- `pre_script` and `post_script` are file names of the scripts folder, run as in §3.4 (`--scripts-dir`, no shell, no folder part); at least one of them is required. `pre_parameter` and `post_parameter` are their arguments.
- The FileMaker script runs as in §3.1, with the keys of `script` (`database`, `script`, `parameter`, `account`, `password`).
- `time_limit_minutes` and `abort` apply to each part, as in §3.1 and §3.4.
- A pre-processing script that does not exit with 0 stops the sequence: the FileMaker script and the post-processing script do not run.
- The post-processing script runs after the FileMaker script, whatever its outcome, and must exit with 0 for the schedule to succeed (public Claris documentation).
- The run succeeds when every part does; otherwise it is logged as failed.

### 3.6 E-mail notifications

With an SMTP server in the settings (section `email`, [settings.md](settings.md)), a schedule with `send_email` mails its addresses after each run: subject `FileMaker Server HOST: schedule "NAME" completed` (or `failed`), a short text with the time. With `email.notifications` on, a failed schedule also mails `email.to`, in a second message. Without an SMTP server, `send_email` only logs a warning. A message that cannot be sent is logged as an error; the schedule's result does not change.

The client is basecraft-server's own, small SMTP client:

- `smtpSecurity` `ssl`: TLS from the start (port 465 by default); `tls`: STARTTLS (port 587 by default); `none`: in clear (port 25). The server's certificate is checked against the Mozilla root certificates (webpki-roots) and the server name.
- `smtpAuth` `plain` (AUTH PLAIN) or `login` (AUTH LOGIN), with `smtpUser` and `smtpPassword`; `none`: no authentication. Authentication needs `ssl` or `tls`: the password is never sent in clear. FileMaker Server's CRAM-MD5 is not offered.
- The password is read from the settings file only: keep that file readable by the server's account. It never goes to the log, nor into an error message.
- Messages are plain text (UTF-8); one SMTP session per message.

## 4. Log

Schedule events go to the server's standard error and, with a logs folder, to `Event.log` ([logs.md](logs.md)), with FileMaker Server's ids for a schedule's start (148) and successful end (150), from protocol captures, and id 0 where FileMaker Server's id is not known:

```
2026-12-04 00:00:01.250 +0100	Information	148	HOST	Schedule "Daily" running.
2026-12-04 00:00:01.250 +0100	Information	0	HOST	Schedule "Daily": 3 file(s) backed up to D:/Backups/Daily_2026-12-04_0000.
2026-12-04 00:00:01.250 +0100	Information	150	HOST	Schedule "Daily" completed.
```

## 5. Not done

- Progressive backups copy whole changed files, not the changed blocks (§6).
- Keep cancelled runs (a cancelled run's folder is removed).
- System scripts run as another user; e-mail with OAuth 2.0 (Microsoft, Google) and CRAM-MD5; e-mail for server events other than schedules, and the "Errors and warnings" level.
- Messages shown in FileMaker Pro (§3.3).
- Hard links for container files (they are copied on every run).
- The `fmsadmin` commands for backups and schedules (ADM-02). The Admin API calls are in [admin-api.md](admin-api.md) §2.6.

## 6. Progressive backups and cancel in basecraft-server

From the public Claris documentation (§1.2); not checked against FileMaker Server's own progressive folder.

- `--progressive DIR` turns progressive backup on; without it the server logs event 779 `Progressive backup is disabled.` at start, as FileMaker Server does.
- Every `--progressive-minutes` (5 by default) the open and paused files are copied into `DIR/Progressive_<date>_<time>/`, exactly like a backup run (§2): under each file's store lock, `_InProgress` while it runs, unchanged files as hard links to the previous copy. Then only the newest copy is kept, so `DIR` holds at most two copies: the last complete one and the one being written (plus the last one of a file closed since, §2).
- The interval is a duration, so time zone and daylight saving changes do not move it.
- **Cancel.** `cancel` at the console (and `Host::cancel_backup`) stops the running backup of hosted files before its next file and after its last copy; the run fails with "cancelled", its `_InProgress` folder is removed and older runs are untouched. With no backup running, nothing happens.

