# Settings (ADM-01)

From the public Claris documentation (the Admin API reference and the Admin Console's general settings).

## 1. What FileMaker Server does

FileMaker Server keeps its settings itself; the Admin Console, the Admin API (`/server/config/general`, `/server/config/security` and one call per other group) and `fmsadmin get|set serverconfig` read and change them. The general settings, with their Admin API names and bounds:

| Name | Type | Bounds |
|---|---|---|
| `cacheSize` | MB | 64 and up |
| `maxFiles` | number of hosted files | 1–256 |
| `maxProConnections` | FileMaker Pro connections | 0–2000 |
| `maxPSOS` | scripts run at once in server sessions | 0–500 |
| `openDatabasesOnStart`, `onlyOpenLastOpenedDatabases`, `useSchedules`, `autostartDBS`, `autostartWPE`, `autostartAIServer` | on or off | — |

At each start the settings in force are written to `Event.log` ([logs.md](logs.md)).

## 2. What basecraft-server does

One JSON file, named with `--config FILE`, read at start. Every key is optional; a missing file gives the defaults; an unknown key or a value out of bounds stops the server with a message. Command-line options override the file for that run (they are not written back). When the Admin API or `fmsadmin set serverconfig` changes a setting, the whole file is rewritten (through a temporary file).

```json
{
  "server": {
    "name": null, "bind": "0.0.0.0", "port": 5003, "httpsPort": 443,
    "databases": "D:/Databases", "backups": "D:/Backups", "schedules": "D:/schedules.json",
    "scriptsDir": null, "admin": "D:/admin.json", "logs": "D:/Logs",
    "earKeys": null, "certs": null, "certsSecret": null, "additionalDatabases": [],
    "progressive": null, "progressiveMinutes": 5, "giopFragment": 0,
    "tlsCert": null, "tlsKey": null, "tlsSelfSigned": false, "maxBodyMB": 256
  },
  "general": {
    "cacheSize": 512, "maxFiles": 125, "maxProConnections": 0, "maxPSOS": 100,
    "openDatabasesOnStart": true, "onlyOpenLastOpenedDatabases": false,
    "useSchedules": true, "autostartDBS": true, "autostartWPE": false, "autostartAIServer": false
  },
  "security": {
    "requireSecureDB": false, "denyGuestAndAutoLogin": false, "allowIP": [], "denyIP": [], "idleMinutes": 0, "listAllFiles": false,
    "lockout": 5, "lockoutMinutes": 5
  },
  "dataAPI": { "enabled": true, "maxSessions": 500 },
  "email": { "notifications": false, "smtpServer": null, "smtpPort": 25,
             "smtpSecurity": "none", "smtpAuth": "none", "smtpUser": null, "smtpPassword": null,
             "from": null, "replyTo": null, "to": null },
  "logging": { "sizeMB": 40, "statsSeconds": 30, "stats": true,
               "topCallStats": false, "clientStats": false }
}
```

| Setting | Command line | Effect |
|---|---|---|
| `server.*` | `--name`, `--bind`, `--port`, `--https-port`, `--databases`, `--backups`, `--schedules`, `--scripts-dir` (`scriptsDir`), `--ear-keys` (`earKeys`), `--certs`, `--certs-secret` (`certsSecret`), `--progressive`, `--progressive-minutes`, `--giop-fragment`, `--admin`, `--logs`, `--tls-cert`, `--tls-key`, `--tls-self-signed`, `--https-tunnel` (`httpsTunnel`), `--max-body-mb` | as the options |
| `server.additionalDatabases` | further `--databases` (the first one sets `server.databases`) | additional database folders (HOST-01) |
| `general.maxFiles` | — | files past this number (in name order) are not hosted |
| `general.maxProConnections` | `--max-clients` | FileMaker Pro clients logged in at once (0: no limit); a change applies at once |
| `general.openDatabasesOnStart` | — | off: every file starts closed (open it with the Admin API or `fmsadmin open`) |
| `general.useSchedules` | — | off: schedules do not run at their times (Run Now still works); a change applies at once |
| `general.maxPSOS` | — | Perform Script on Server runs at once (0: none); past it a run does not start and its last error is 812 ("Exceeded host's capacity"); a change applies at once. Schedules and Data API scripts are not counted |
| `general.onlyOpenLastOpenedDatabases` | — | with `openDatabasesOnStart`: at start, only the files open when the server last ran are opened. The list is kept beside the settings file as `<name>.open.json`, written when the open files change (not while the server is stopped, since stopping closes them all); without `--config`, or at the first start, every file opens |
| `general.cacheSize` | — | kept, shown and logged at start; no effect: the server holds each hosted file in memory whole (BaseCraft's store), so there is no page cache to size |
| `general.autostart*` | — | kept and shown; no effect: there is one process, started by hand (no web publishing or AI process to start) |
| `security.allowIP`, `denyIP` | `--allow-ip`, `--deny-ip` (added to the file's lists) | [security.md](security.md) |
| `security.idleMinutes`, `listAllFiles` | `--idle-minutes`, `--list-all-files` | [security.md](security.md) |
| `security.lockout`, `lockoutMinutes` | `--lockout`, `--lockout-minutes` | [security.md](security.md) §2.7 |
| `security.requireSecureDB` | — | "password-protected databases only": a file is opened (at start, by the Admin API, `fmsadmin` or the console) only if every active account with full access needs a password: not the guest, not a FileMaker account with an empty password (accounts of an identity provider count as protected). Another file stays closed, with a warning in `Event.log`; a change applies to the next open |
| `security.denyGuestAndAutoLogin` | — | guest and automatic login denied ([security.md](security.md) §2.9): [Guest] cannot sign in, a file set to log in automatically is not opened; applies at once to sign-ins, to the next open for files |
| `dataAPI.enabled` | — | the Data API switch of `PATCH /fmdapi/config`; a change applies at once |
| `dataAPI.maxSessions` | — | Data API sessions open at once on the whole server (1–100 000, default 500, our value); past it a login gets 956; a change applies at once |
| `email.*` | — | e-mail notifications of schedules ([backups.md](backups.md) §3.6): `smtpServer` (none: no e-mail), `smtpPort` (25 becomes 465 with `smtpSecurity` `ssl`, 587 with `tls`), `smtpSecurity` `none`/`ssl`/`tls`, `smtpAuth` `none`/`plain`/`login`, `smtpUser`, `smtpPassword` (never logged), `from`, `replyTo`, `to` (addresses separated by commas), `notifications` (failed schedules also mail `to`); read at start |
| `logging.*` | — | log size limit, statistics interval, `Stats.log`, `TopCallStats.log` and `ClientStats.log` switches ([logs.md](logs.md)) |

Default values are ours where the public documentation gives none (`maxFiles` 125, `cacheSize` 512, `maxPSOS` 100, log size 40 MB, statistics every 30 s).
