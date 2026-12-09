# `fmsadmin` command line (ADM-02)

From the public Claris documentation of FileMaker Server's `fmsadmin` (`fmsadmin command [options]`, `-u` user, `-p` password, `-y` no confirmation).

`basecraft-server fmsadmin` talks to the server running on the same machine through the Admin API ([admin-api.md](admin-api.md)), in clear on the loopback address of the HTTPS port (where the Admin API accepts a login without TLS), logs in as the server administrator and logs out when done. The port is `--port N`, or `server.httpsPort` of `--config FILE`, or 443. A missing user name or password is read from standard input; the password is never printed or logged.

| Command | Admin API |
|---|---|
| `list files [-s]` | `GET /databases`: one path per file; with `-s` id, name, clients, size, status, extended privileges |
| `list clients [-s]` | `GET /clients`; `-s` adds address, connect time, duration and files |
| `list schedules` | `GET /schedules` |
| `open`, `close [-m MSG]`, `pause`, `resume` `[FILE...]` | `PATCH /databases/{id}` for each file (name with or without `.fmp12`, or id), all files when none is named; a file already in that state is shown, not an error |
| `disconnect client [ID] [-m MSG] [-t SECONDS]` | `DELETE /clients/{id}`; every client when no id is given |
| `backup [FILE...] [-k N] [-x] [--verify] [-d FOLDER]` | `POST /server/backup` (basecraft-server's own call) into the default backup folder, or `FOLDER` (an absolute path; it and the database folder may not contain each other) |
| `cancel backup` | `DELETE /server/backup` (basecraft-server's own call): the running backup stops before its next file, its unfinished folder is removed |
| `verify [FILE...]` | `POST /server/verify` (basecraft-server's own call): the consistency check of each open or paused file named (all by default), read under its store lock while it stays open; exit status 1 when one fails |
| `remove [FILE...]` | `DELETE /databases/{id}` for each closed file: it moves to `Removed_by_admin/` in its database folder; an open file is shown with "close it first" |
| `send -m MESSAGE [-c ID] [FILE...]` | `POST /clients/{id}/message` for each client (the one of `-c`, those with one of the files open, or all); the message is logged, not shown in FileMaker Pro ([admin-api.md](admin-api.md)) |
| `run schedule ID` | `PATCH /schedules/{id}` with `RUNNING` |
| `enable schedule ID`, `disable schedule ID` | `PATCH /schedules/{id}` with `enabled` |
| `delete schedule ID` | `DELETE /schedules/{id}` |
| `list plugins`, `plugin list` | an empty list: basecraft-server runs no server plug-ins (HOST-05) |
| `certificate create SUBJECT` | `PATCH /server/certificate/csr`: prints the signing request; its key stays in the certificate folder ([security.md](security.md)) |
| `certificate import CERT [--keyfile KEY] [--intermediateCA CHAIN]` | `PATCH /server/certificate/import` with the files' PEM text |
| `certificate delete`, `certificate info` | `DELETE /server/certificate/delete` (a self-signed certificate is presented again), `GET /server/certificate/info` |
| `get serverconfig` | `GET /server/config/general`, as `Name = value` |
| `set serverconfig NAME=VALUE...` | `PATCH /server/config/general` |
| `start server`, `stop server`, `restart server` | `PATCH /server/status` |
| `status`, `status file NAME`, `status client ID` | the server's, a file's or a client's state |
| `help` | |

Names for `get|set serverconfig`: `CacheSize`, `HostedFiles`, `ProConnections`, `ScriptSessions`, `OnlyOpenLastOpenedDatabases`, `UseSchedules`, or the Admin API names ([settings.md](settings.md)), in any case. `StartupRestorationEnabled` (startup restoration after an unexpected shutdown) is not supported; opening the hosted files at start is `openDatabasesOnStart`, by its Admin API name only. Values: numbers, `true`/`false` (`on`/`off`).

On an error the command prints `Error: <code> (<text>)` with the Admin API's code (212 wrong login, 802 no such database, 960 bad value) and exits with status 1. Command words are case-insensitive.

Not supported: `resetpw`, `--keyfilepass` (an encrypted private key needs a crate the project does not use), plug-in install, enable and disable (no server plug-ins), and the commands for web publishing, standby servers and licences; `-y` is accepted and ignored (nothing asks for confirmation).
