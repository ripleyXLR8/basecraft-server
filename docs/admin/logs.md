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

`TopCallStats.log` has a header line, then one line per call among the 25 longest of each interval, 12 tab-separated columns: time of the sample, the call's start and end in seconds since the server started, total elapsed (µs), operation, target, network bytes in and out, elapsed, wait and I/O time (µs), client name. `ClientStats.log` has a header line, then one line per client per interval, 9 columns: time, network bytes in and out, remote calls, remote calls in progress, elapsed, wait and I/O time (µs), client name.

`Stats.log` has a header line, then 18 tab-separated columns: time, network KB/s in and out, disk KB/s read and written, cache hit %, cache unsaved %, FileMaker Pro clients, open databases, ODBC/JDBC, WebDirect and Custom Web Publishing clients, remote calls per second, remote calls in progress, elapsed, wait and I/O time per call (µs), FileMaker Go clients.

When a file reaches the size limit it is renamed `<name>-old.log` and a new one is started.

Event numbers seen (messages in our words):

| Log | Number | Event |
|---|---|---|
| Access | 638 | a client opens a connection (computer, address, product) |
| Access | 94 / 98 | a client opens / closes a database as an account |
| Access | 22 | a client closes its connection |
| Event | 162, 120, 74, 166, 613, 936, 606, 434, 968, 1259, 468, 472, 178, 492, 597, 1003, 1004 | start-up: version, host name, maximum files, cache size, maximum FileMaker Pro connections, maximum server scripts, database folder, backup folder, open at start, only last opened, file list filtering, schedules, log size, statistics interval, statistics, client statistics, top call statistics |
| Event | 486 | Database Server started |
| Event | 488, 140, 490 | stopping the Database Server, closing a database, Database Server stopped |
| Event | 148, 150 | a schedule runs, a schedule has run |
| Event | 418, 184 | opening a database, database opened |
| Event | 737, 738, 739, 740, 741 | an administrator opens, closes, pauses, resumes, closes for verification a database |
| Event | 168, 422, 426 | database closed, paused, resumed |
| Event | 694, 687, 633 | consistency check: open with check, started, passed |

## 2. What basecraft-server does

- `--logs DIR` (or `server.logs` in the settings, [settings.md](settings.md)) names the logs folder, made if missing. Without it, lines go to standard error only; with it, to standard error and the files.
- `Event.log`: the start-up block (§1 numbers, our wording), file events (open at start, administrator actions), backups and schedules (number 0 where FileMaker Server's is not known), setting changes (0).
- `Event.log`, administrators (number 0: FileMaker Server's numbers are not known, to verify): logins, refused logins and lock-outs with the name tried and the client's address (warnings; never the password; at most 10 lines a minute, and none for an attempt on a locked name, so that they cannot push the other events out of the log: the next line tells how many were left out), refused calls of a role, administrator roles and the root administrator changed, certificates, downloads, uploads and removals of databases, encryption passwords saved or cleared (never the password), schedule changes and runs by hand, client disconnections and messages.
- `Access.log`: 638, 94, 98 (for each file still open when the session ends) and 22. A client is named `user (computer) [address]`.
- `Stats.log`: header and one sample every `logging.statsSeconds` (30 s by default) when `logging.stats` is on. Measured: network KB/s in and out, disk KB/s read (hosted files opened) and written (hosted files saved), FileMaker Pro clients, open databases, remote calls per second, remote calls in progress, elapsed time per call, wait time per call (time spent waiting for a hosted file's lock) and I/O time per call (time spent reading or writing a hosted file on disk), in µs, over FileMaker Pro's calls on port 5003. Cache hit % is 100 and cache unsaved % is 0 by construction, not by counting: a hosted file is held in memory whole, so every read is served from memory, and each commit is written to disk before its reply. ODBC/JDBC, WebDirect, Custom Web Publishing and FileMaker Go clients are 0 (not served).
- `TopCallStats.log` (`logging.topCallStats`, off by default): the 25 longest calls finished in each interval, longest first. Operation is the call's GIOP operation (`Perform`, `Connect`, `Tickle`…), target the files the session has open; wait and I/O time as in `Stats.log`, for that call.
- `ClientStats.log` (`logging.clientStats`, off by default): one line per client that made or had a call in progress in the interval; wait and I/O time summed over its calls.
- A client is named `user (computer) [address]` in both.
- Stop events: stopping the server (Admin API `PATCH /server/status` `STOPPED`, `fmsadmin stop server`, the console's `quit`) logs 488, then 140 and the close events of each open file, then 490; starting it again logs 486. `quit` then ends the process. A process stopped from outside (a signal) logs nothing: catching signals needs code this project does not have.
- Rotation: past `logging.sizeMB` (40 MB by default) the file becomes `<name>-old.log`, replacing an older one.
- Not written: the Data API and web publishing logs.
