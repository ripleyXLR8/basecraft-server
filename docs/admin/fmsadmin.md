# `fmsadmin` command line (ADM-02)

From the public Claris documentation of FileMaker Server's `fmsadmin` (`fmsadmin command [options]`, `-u` user, `-p` password, `-y` no confirmation).

`basecraft-server fmsadmin` talks to the server running on the same machine through the Admin API ([admin-api.md](admin-api.md)), in clear on the loopback address of the HTTPS port (where the Admin API accepts a login without TLS), logs in as the server administrator and logs out when done. The port is `--port N`, or `server.httpsPort` of `--config FILE`, or 443. A missing user name or password is read from standard input; the password is never printed or logged.

| Command | Admin API |
|---|---|
| `list files [-s]` | `GET /databases`: one path per file; with `-s` id, name, clients, size, status, extended privileges |
| `list clients [-s]` | `GET /clients`; `-s` adds address, connect time, duration and files |
| `list schedules [-s]` | `GET /schedules`: id, name, type, enabled; `-s` adds status, last run, last error and next run |
| `open [--key PASSWORD [--savekey]]`, `close [-m MSG] [-t SECONDS] [-f]`, `pause`, `resume` `[FILE...]` | `PATCH /databases/{id}` for each file (name with or without `.fmp12`, or id), all files when none is named; a file already in that state is shown, not an error (for `open`, a paused file too: it stays paused). A file that does not open (encrypted without its password, refused by the security settings, server stopped) does not stop the others; the command then ends with the errors and status 1. `--key` is the encryption password, `--savekey` keeps it on the server |
| `disconnect client [ID] [-m MSG] [-t SECONDS]` | `DELETE /clients/{id}`; every client when no id is given |
| `backup [FILE...] [-k N] [-n] [-x] [-d FOLDER]` | `POST /server/backup` (basecraft-server's own call) into the default backup folder, or `FOLDER` (an absolute path, or `filewin:/D:/Folder/`, `filelinux:/folder/`; it and the database folder may not contain each other) |
| `cancel backup` | `DELETE /server/backup` (basecraft-server's own call): the running backup stops before its next file, its unfinished folder is removed |
| `verify [FILE...]` | `POST /server/verify` (basecraft-server's own call): the consistency check of each open or paused file named (all by default), read under its store lock while it stays open; exit status 1 when one fails |
| `remove [FILE...]` | `DELETE /databases/{id}` for each closed file: it moves to `Removed_by_admin/` in its database folder; an open file is shown with "close it first" |
| `send -m MESSAGE [-c ID] [FILE...]` | `POST /clients/{id}/message` for each client (the one of `-c`, those with one of the files open, or all); the message is logged, not shown in FileMaker Pro ([admin-api.md](admin-api.md)) |
| `run schedule ID` | `PATCH /schedules/{id}` with `RUNNING`, then `GET /schedules/{id}` until the run ends; status 1 if it failed, was running already, or goes on after `-w` seconds (it is not stopped) |
| `enable schedule ID`, `disable schedule ID` | `PATCH /schedules/{id}` with `enabled` |
| `delete schedule ID` | `DELETE /schedules/{id}` |
| `list plugins`, `plugin list` | an empty list: basecraft-server runs no server plug-ins (HOST-05) |
| `certificate create SUBJECT` | `PATCH /server/certificate/csr`: prints the signing request; its key stays in the certificate folder ([security.md](security.md)) |
| `certificate import CERT [--keyfile KEY [--keyfilepass PASSWORD]] [--intermediateCA CHAIN]` | `PATCH /server/certificate/import` with the files' PEM text, and the encrypted key's password as `password` |
| `certificate delete`, `certificate info` | `DELETE /server/certificate/delete` (a self-signed certificate is presented again), `GET /server/certificate/info` |
| `get serverconfig` | `GET /server/config/general`, as `Name = value` |
| `set serverconfig NAME=VALUE...` | `PATCH /server/config/general` |
| `start server`, `stop server`, `restart server` `[-m MSG] [-t SECONDS] [-f]` | `PATCH /server/status` |
| `status`, `status file NAME`, `status client ID` | the server's, a file's or a client's state |
| `resetpw [-u NEWUSER] [-p NEWPASSWORD]` | none: works with the server stopped or running (below) |
| `help` | |

Options have the letters of the public Claris documentation: `-n` (`--clone`) makes a clone, `-x` (`--verify`) checks each copy, `-t` (`--gracetime`) leaves clients that many seconds before a close or a stop disconnects them (90 by default; the command goes on as soon as no client has a file open), `-f` (`--force`) leaves them none, `-w` (`--wait`) gives up after that many seconds without an answer (by default 10 minutes; for `close`, `stop` and `restart`, counted after the grace time), `-h` shows the help. Short options can be grouped and carry their value: `close -ym "Back at six"`, `close -t300`. `disconnect client` has no grace time unless `-t` gives one (FileMaker Server's default to verify). The message is logged only, so clients are not told of the grace time.

Two differences from the public Claris documentation: there 90 seconds is also the least grace time, while basecraft-server accepts any value, such as `-t 1`; and there `-f` on `close` is described only as closing without asking for confirmation, so that it leaves no grace time is basecraft-server's choice (to verify).

Names for `get|set serverconfig`: `CacheSize`, `HostedFiles`, `ProConnections`, `ScriptSessions`, `OnlyOpenLastOpenedDatabases`, `UseSchedules`, or the Admin API names ([settings.md](settings.md)), in any case. `StartupRestorationEnabled` (startup restoration after an unexpected shutdown) is not supported; opening the hosted files at start is `openDatabasesOnStart`, by its Admin API name only. Values: numbers, `true`/`false` (`on`/`off`).

On an error the command prints `Error: <code> (<text>)` with the Admin API's code (212 wrong login, 802 no such database, 960 bad value) and exits with status 1. Command words are case-insensitive.

`resetpw` resets the Admin Console password, as in the public Claris documentation. FileMaker Server asks for the PIN chosen at installation; basecraft-server has no PIN, and the right to write the administrator file on the server machine stands in for it. The file is `--admin FILE`, or `server.admin` of `--config FILE`. The new password (`-p`, or asked on standard input; at least 8 characters) replaces the root administrator's, under the name given with `-u` or the current one (not empty, and not the name of an administrator role, as for the Admin API's root administrator change); roles and the hash's rounds stay. A running server reads the file again at each Admin API login, so the new password works at once; tokens already issued keep working until they lapse. A role or root change made later through such a token starts from the file as it is then, so it keeps the reset. Not checked with FileMaker Pro 26 or FileMaker Server's own `fmsadmin`.

Not supported: plug-in install, enable and disable (no server plug-ins), `clearkey` (the Admin API clears a saved encryption password with `saveKey` false), offline backups (`-o`), and the commands for web publishing, standby servers and licences; `-y` is accepted and ignored (nothing asks for confirmation).
