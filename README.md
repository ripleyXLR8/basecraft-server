# basecraft-server

A server, written in Rust, that hosts FileMaker `.fmp12` files for several users at once. It is meant to be interoperable with FileMaker Server 26, so that FileMaker Pro clients and [BaseCraft](https://github.com/ripleyXLR8/basecraft) clients can both connect to it.

**Not affiliated with Claris International Inc.** FileMaker is a trademark of Claris International Inc.

> **Early work.** FileMaker Pro 26 can open a file hosted by basecraft-server, browse it, find records, edit, create and delete records, and change its structure (fields, tables, relationships, layouts, scripts, value lists). Large files work too: a commit on a 40 000-record file writes only what changed and takes a fraction of a second. Container fields work too, files of several megabytes included. Scripts run on the server with Perform Script on Server. Web apps and BaseCraft's File › Open Remote reach the files through the FileMaker Data API. Backups and schedules (backups, server-side scripts) run while files stay open. Much is still missing (thumbnails and streaming). Follow the progress, milestone by milestone, in [docs/STATUS.md](docs/STATUS.md).

```
basecraft-server --databases DIR [--bind IP] [--port 5003] [--name NAME]
                 [--tls-cert PEM --tls-key PEM | --tls-self-signed] [--https-port 443] [--https-tunnel]
                 [--max-body-mb 256] [--backups DIR] [--schedules FILE] [--scripts-dir DIR]
                 [--databases DIR2 ...] [--progressive DIR [--progressive-minutes 5]]
                 [--giop-fragment OCTETS]
                 [--allow-ip CIDR,...] [--deny-ip CIDR,...] [--max-clients N]
                 [--idle-minutes N] [--list-all-files] [--admin FILE]
                 [--config FILE] [--logs DIR]
                 [--certs DIR] [--ear-keys FILE] [--lockout N] [--lockout-minutes N]
basecraft-server admin-password --user NAME --file FILE
basecraft-server certificate request --certs DIR --subject /CN=HOST[/O=…]
basecraft-server certificate import --certs DIR --cert PEM [--chain PEM] [--key PEM]
basecraft-server backup --databases DIR --to DIR [--name NAME] [--keep N] [--verify] [--clone]
basecraft-server fmsadmin [-u USER] [-p PASSWORD] [--port N | --config FILE] COMMAND
basecraft-server tool --<command> ...
```

Every `.fmp12` file at the top of `DIR` is hosted; further `--databases` options add database folders (a file name already hosted is skipped). Files dropped into a folder while the server runs are listed closed within 10 s. The server's console (standard input) takes `list`, `open`, `close`, `pause`, `resume` with a file name or `all`, and `rescan`; opening a closed file reads it from disk again, so a file can be replaced while closed. `--giop-fragment N` sends replies longer than N octets as GIOP fragments, as FileMaker Server does; by default replies go whole. With a TLS option, clients that open with a TLS handshake get TLS on the same port and the others are served in clear ([docs/protocol/tls.md](docs/protocol/tls.md)); FileMaker Pro only stays in TLS with a certificate that Windows trusts, for the host name it was given (not an IP address). FileMaker Pro uploads container data above about 1 MB to the HTTPS port (443 by default, `0` turns it off), which uses the TLS certificate or a self-signed one ([docs/protocol/containers.md](docs/protocol/containers.md) §6).

The same port serves the FileMaker Data API at `/fmi/data/vLatest/` ([docs/protocol/data-api.md](docs/protocol/data-api.md)): accounts whose privilege set has the `fmrest` extended privilege log in with Basic authentication and get a token that expires after 15 minutes without use. Request bodies, container uploads included, are limited to `--max-body-mb` (256 MB by default). For example:

```
curl -k -X POST https://host/fmi/data/vLatest/databases/Contacts/sessions -u api -H "Content-Type: application/json" -d "{}"
curl -k https://host/fmi/data/vLatest/databases/Contacts/layouts/Contacts/records -H "Authorization: Bearer <token>"
```

The OData v4 API is served at `/fmi/odata/v4/` on the same port ([docs/protocol/odata.md](docs/protocol/odata.md)): accounts whose privilege set has `fmodata` send Basic credentials with each request. Each table occurrence is an entity set, with `$filter`, `$select`, `$orderby`, `$top`, `$skip`, `$count` and `$expand`; records are created, edited and deleted (one by one or by `$filter`, containers included), scripts run with `Script.{name}`, `$batch` groups requests (change sets all or nothing), and accounts with full access create and change tables, fields and indexes. For example:

```
curl -k -u odata "https://host/fmi/odata/v4/Contacts/Contacts?\$filter=City%20eq%20'London'&\$select=Name"
```

Back up the folder first: commits are written to the files.

Backups ([docs/admin/backups.md](docs/admin/backups.md)): `--backups DIR` is the backup folder; typing `backup` in the server's console copies every hosted file into a `Backup_<date>_<time>` folder while the files stay open. `--schedules FILE` names a JSON file of schedules: backups (keep N, verify, clone), FileMaker scripts run as an account, script sequences (a program, a script, a program), database verification, messages, and programs of the `--scripts-dir` folder; once, daily, weekly, every N days or every N minutes. `basecraft-server backup` backs up a database folder from the command line. `--progressive DIR` keeps a copy of every hosted file in `DIR`, brought up to date every `--progressive-minutes` (5 by default). `cancel` in the console stops the running backup and removes its unfinished folder; `quit` stops the server, logging the stop events, and ends the process.

Network access ([docs/admin/security.md](docs/admin/security.md)): FileMaker Pro clients need an account whose privilege set has `fmapp`, Data API callers one with `fmrest`; the Hosts dialog lists only the files the account can open (`--list-all-files` lists them all). `--allow-ip` and `--deny-ip` take IPv4 and IPv6 addresses or ranges (`10.0.0.0/8`, `fe80::/10`) and apply to port 5003 and the HTTPS port; a refused client's connection is closed at once. `--max-clients` limits the FileMaker Pro clients logged in at once (others get error 812), and `--idle-minutes` disconnects idle clients whose privilege set has "Disconnect user from server when idle". For example, `--allow-ip 192.168.1.0/24 --deny-ip 192.168.1.66 --max-clients 20 --idle-minutes 60`.

Security ([docs/admin/security.md](docs/admin/security.md)): after 5 wrong passwords in a row an account is locked out of that file for 5 minutes (error 214), on port 5003 and the Data API alike (`--lockout`, `--lockout-minutes`). Encrypted files open with their encryption password, saved in the key file of `--ear-keys` or given through the Admin API, and stay encrypted on disk and in backups. `--certs DIR` keeps the server certificate: `basecraft-server certificate request` makes a signing request, `certificate import` installs the issued certificate, and the running server presents a new one without a restart.

File tools ([docs/admin/tools.md](docs/admin/tools.md)): `basecraft-server tool` works on closed files like FileMaker Server's developer tool: copies, compacted copies, clones, save as XML, encryption on, changed or off, account passwords, recovery, the consistency check, renaming files with their data sources, sizes, removing admin access, a new file UUID, and uploading files to the local server. Each command that reads or changes a file needs a full-access account of the file.

Admin API ([docs/admin/admin-api.md](docs/admin/admin-api.md)): `basecraft-server admin-password --user admin --file admin.json` reads a password on standard input and writes the server administrator's name and password hash; start the server with `--admin admin.json`. The FileMaker Admin API v2 at `/fmi/admin/api/v2/` on the HTTPS port then stops and starts the server, opens, closes, pauses, resumes and removes databases (a removed file moves into `Removed_by_admin` inside the database folder), lists and disconnects FileMaker Pro clients, edits and runs the schedules of `--schedules`, downloads and uploads database files, changes the general and security settings, turns the Data API on or off, manages administrator roles (their own passwords, home folder and privileges), opens encrypted files and imports certificates. For example:

```
curl -k -X POST https://host/fmi/admin/api/v2/user/auth -u admin
curl -k https://host/fmi/admin/api/v2/databases -H "Authorization: Bearer <token>"
curl -k -X PATCH https://host/fmi/admin/api/v2/databases/2 -H "Authorization: Bearer <token>" -H "Content-Type: application/json" -d "{\"status\": \"CLOSED\"}"
```

Settings ([docs/admin/settings.md](docs/admin/settings.md)): `--config FILE` names a JSON settings file read at start: the options above, the general settings (`maxFiles`, `maxProConnections`, `openDatabasesOnStart`, `useSchedules`, …), the security settings, the Data API switch and the log settings. `maxPSOS` limits the Perform Script on Server runs at once, `requireSecureDB` hosts only files whose full access accounts all have a password, and `onlyOpenLastOpenedDatabases` opens at start only the files open at the last run. Options given on the command line override it for the run. Changes made through the Admin API (`PATCH /server/config/general`) or `fmsadmin set serverconfig` are saved to it.

Logs ([docs/admin/logs.md](docs/admin/logs.md)): `--logs DIR` writes `Event.log`, `Access.log`, `Stats.log` (network, remote calls and their time measured) and, when turned on, `TopCallStats.log` and `ClientStats.log` in FileMaker Server's layout (tab-separated, local time with milliseconds and UTC offset, level, event number, host, message); a file past the size limit (40 MB) becomes `<name>-old.log`.

Command line ([docs/admin/fmsadmin.md](docs/admin/fmsadmin.md)): `basecraft-server fmsadmin` runs the usual `fmsadmin` commands against the server on the same machine, through the Admin API, as the administrator of `--admin` (password asked on standard input when `-p` is not given). For example:

```
basecraft-server fmsadmin --config settings.json -u admin list files -s
basecraft-server fmsadmin --config settings.json -u admin pause Contacts
basecraft-server fmsadmin --config settings.json -u admin set serverconfig hostedfiles=50 proconnections=20
basecraft-server fmsadmin --config settings.json -u admin backup -k 7
basecraft-server fmsadmin --config settings.json -u admin disconnect client 3 -m "Maintenance" -t 60
basecraft-server fmsadmin --config settings.json -u admin backup -d D:/Offsite
basecraft-server fmsadmin --config settings.json -u admin verify Contacts
basecraft-server fmsadmin --config settings.json -u admin remove Old
```

Web admin console ([docs/admin/console.md](docs/admin/console.md)): with `--admin`, `https://host/admin-console` is a page for the server administrator, built on the Admin API: server status, files (open, close, pause, resume, remove), clients (disconnect), schedules and backups (run now, enable, disable, delete, edit a schedule's time, new daily backup, new script schedule), and the settings.

## Progress

| Measure | Count |
|---|---|
| Documented | 30 of 35 milestones |
| Implemented | 31 of 35 |
| Verified with FileMaker Pro 26 | 24 of 35 |

The details, area by area, are in [docs/STATUS.md](docs/STATUS.md).

## Which project do I need?

| You want to… | Use |
|---|---|
| Open, design, browse or script a `.fmp12` file on your own computer, or in the browser | [**BaseCraft**](https://github.com/ripleyXLR8/basecraft), the desktop app |
| Work on a file already hosted by FileMaker Server or basecraft-server | [BaseCraft](https://github.com/ripleyXLR8/basecraft#remote-files-filemaker-server-data-api), via **File › Open Remote…** (Data API) |
| Share a file with several users over the network | **basecraft-server** (this project), early stage |

basecraft-server reads and writes `.fmp12` files with BaseCraft's `fmp12` crate.

## Method

**Its behaviour comes from these sources:**
- protocol captures;
- the public Claris documentation.

**What the repository contains:**
- Rust code written for this project;
- documentation written in our own words, in [docs/protocol/](docs/protocol/).

**What it never contains:**
- Claris binaries;
- copied code, assets or texts;
- licence keys.

Nothing here generates, validates or bypasses a licence.

## License

MIT, see [LICENSE](LICENSE).
