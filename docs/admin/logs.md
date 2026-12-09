# Log files (ADM-03)

From protocol captures (the structure of a running FileMaker Server 26's `Logs` folder: field counts, header lines, event numbers) and the public Claris documentation (the log file pages of the FileMaker Server help).

## 1. What FileMaker Server does

The `Logs` folder holds, among others:

| File | Content |
|---|---|
| `Event.log` | start and stop, settings in force at start, files opened, closed, paused, resumed, consistency checks, backups, schedules, warnings and errors |
| `Access.log` | client connections and disconnections, files opened and closed by account |
| `Stats.log` | server statistics, one sample per interval |
| `TopCallStats.log` | the 25 longest client calls of each interval |
| `ClientStats.log` | statistics per client (off by default) |

`Event.log` and `Access.log`: one line per event, five fields separated by tabs:

1. local time with milliseconds and UTC offset, `YYYY-MM-DD HH:MM:SS.mmm +HHMM`;
2. level: `Information`, `Warning` or `Error`;
3. event number;
4. the server's host name;
5. the message; quoted values in straight double quotes, client addresses in `[ ]`.

`Stats.log` has a header line, then 18 tab-separated columns: time, network KB/s in and out, disk KB/s read and written, cache hit %, cache unsaved %, FileMaker Pro clients, open databases, ODBC/JDBC, WebDirect and Custom Web Publishing clients, remote calls per second, remote calls in progress, elapsed, wait and I/O time per call (µs), FileMaker Go clients.

When a file reaches the size limit it is renamed `<name>-old.log` and a new one is started.

Event numbers seen (messages in our words):

| Log | Number | Event |
|---|---|---|
| Access | 638 | a client opens a connection (computer, address, product) |
| Access | 94 / 98 | a client opens / closes a database as an account |
| Access | 22 | a client closes its connection |
| Event | 162, 120, 74, 166, 613, 936, 606, 434, 968, 1259, 468, 472, 178 | start-up: version, host name, maximum files, cache size, maximum FileMaker Pro connections, maximum server scripts, database folder, backup folder, open at start, only last opened, file list filtering, schedules, log size |
| Event | 486 | Database Server started |
| Event | 418, 184 | opening a database, database opened |
| Event | 737, 738, 739, 740, 741 | an administrator opens, closes, pauses, resumes, closes for verification a database |
| Event | 168, 422, 426 | database closed, paused, resumed |
| Event | 694, 687, 633 | consistency check: open with check, started, passed |

## 2. What basecraft-server does

- `--logs DIR` (or `server.logs` in the settings, [settings.md](settings.md)) names the logs folder, made if missing. Without it, lines go to standard error only; with it, to standard error and the files.
- `Event.log`: the start-up block (§1 numbers, our wording), file events (open at start, administrator actions), backups and schedules (number 0 where FileMaker Server's is not known), setting changes (0).
- `Access.log`: 638, 94, 98 (for each file still open when the session ends) and 22. A client is named `user (computer) [address]`.
- `Stats.log`: header and one sample every `logging.statsSeconds` (30 s by default) when `logging.stats` is on; only FileMaker Pro clients and open databases are measured, the other columns are 0 (cache hit 100).
- Rotation: past `logging.sizeMB` (40 MB by default) the file becomes `<name>-old.log`, replacing an older one.
- Not written: `TopCallStats.log`, `ClientStats.log`, the Data API and web publishing logs; stop events (the process is stopped from outside).
