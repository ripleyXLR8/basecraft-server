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
    "earKeys": null, "certs": null, "additionalDatabases": [],
    "progressive": null, "progressiveMinutes": 5, "giopFragment": 0,
    "tlsCert": null, "tlsKey": null, "tlsSelfSigned": false, "maxBodyMB": 256
  },
  "general": {
    "cacheSize": 512, "maxFiles": 125, "maxProConnections": 0, "maxPSOS": 100,
    "openDatabasesOnStart": true, "onlyOpenLastOpenedDatabases": false,
    "useSchedules": true, "autostartDBS": true, "autostartWPE": false, "autostartAIServer": false
  },
  "security": {
    "requireSecureDB": false, "allowIP": [], "denyIP": [], "idleMinutes": 0, "listAllFiles": false,
    "lockout": 5, "lockoutMinutes": 15
  },
  "dataAPI": { "enabled": true },
  "logging": { "sizeMB": 40, "statsSeconds": 30, "stats": true,
               "topCallStats": false, "clientStats": false }
}
```

| Setting | Command line | Effect |
|---|---|---|
| `server.*` | `--name`, `--bind`, `--port`, `--https-port`, `--databases`, `--backups`, `--schedules`, `--scripts-dir` (`scriptsDir`), `--ear-keys` (`earKeys`), `--certs`, `--progressive`, `--progressive-minutes`, `--giop-fragment`, `--admin`, `--logs`, `--tls-cert`, `--tls-key`, `--tls-self-signed`, `--max-body-mb` | as the options |
| `server.additionalDatabases` | further `--databases` (the first one sets `server.databases`) | additional database folders (HOST-01) |
| `general.maxFiles` | — | files past this number (in name order) are not hosted |
| `general.maxProConnections` | `--max-clients` | FileMaker Pro clients logged in at once (0: no limit); a change applies at once |
| `general.openDatabasesOnStart` | — | off: every file starts closed (open it with the Admin API or `fmsadmin open`) |
| `general.useSchedules` | — | off: schedules do not run at their times (Run Now still works); a change applies at once |
| `general.cacheSize`, `maxPSOS`, `onlyOpenLastOpenedDatabases`, `autostart*` | — | kept and shown; no effect |
| `security.allowIP`, `denyIP` | `--allow-ip`, `--deny-ip` (added to the file's lists) | [security.md](security.md) |
| `security.idleMinutes`, `listAllFiles` | `--idle-minutes`, `--list-all-files` | [security.md](security.md) |
| `security.lockout`, `lockoutMinutes` | `--lockout`, `--lockout-minutes` | [security.md](security.md) §2.7 |
| `security.requireSecureDB` | — | kept and shown; no effect |
| `dataAPI.enabled` | — | the Data API switch of `PATCH /fmdapi/config`; a change applies at once |
| `logging.*` | — | log size limit, statistics interval, `Stats.log`, `TopCallStats.log` and `ClientStats.log` switches ([logs.md](logs.md)) |

Default values are ours where the public documentation gives none (`maxFiles` 125, `cacheSize` 512, `maxPSOS` 100, log size 40 MB, statistics every 30 s).
