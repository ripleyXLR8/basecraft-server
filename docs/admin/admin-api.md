# Admin API (API-03) and the server administrator (SEC-05)

The FileMaker Admin API v2 lets a script or tool administer the server over HTTPS. First what FileMaker Server 26 does, from the public Claris documentation (the Admin API guide and the API reference that comes with FileMaker Server); then what basecraft-server does. Nothing here was compared with a running FileMaker Server: its Admin API needs administrator credentials. Points the public documentation leaves open are marked (to verify).

## 1. What FileMaker Server does

### 1.1 Transport and envelope

- Base path: `https://<host>/fmi/admin/api/v2`. Bodies are JSON.
- Every reply has the shape `{"response": {…}, "messages": [{"code": "<text>", "text": "<text>"}]}`. The field is `text`, where the Data API says `message`. On an error, `response` is empty.
- The error codes and texts in `messages` are not listed in the public documentation (to verify).

### 1.2 Sessions

- `POST /user/auth` with `Authorization: Basic <name:password>` of the server administrator returns `response.token`.
- Every other call carries `Authorization: Bearer <token>`.
- A token lapses 15 minutes after the last call that used it, or when `DELETE /user/auth/{token}` ends it. Each login opens a new session.

### 1.3 Calls

| Area | Calls |
|---|---|
| Server | `GET /server/metadata`; `GET`, `PATCH /server/status` (`RUNNING`, `STOPPED`; `messageText`, `graceTime`); `GET /server/config/general` (`maxFiles`, `maxProConnections`, `useSchedules`, …); `GET /server/config/security` |
| Databases | `GET /databases` (per file: `id`, `filename`, `folder`, `size`, `status`, `clients`, `enabledExtPrivileges`, `isEncrypted`, …; with `totalDBCount`, `openDBCount`); `PATCH /databases/{id}` and `PATCH /databases` with `status` `OPENED`, `PAUSED`, `RESUMED`, `CLOSED`, `FLUSHED` or `PRESNAPSHOT` and `messageText`; `DELETE /databases/{id}` removes a file from hosting. The documentation calls these asynchronous: confirm with `GET /databases`. In the list, `Normal` means open |
| Clients | `GET /clients` (per client: `id`, `userName`, `computerName`, `ipaddress`, `appType`, `appVersion`, `connectTime`, `guestFiles[]`, …; counts per kind such as `fmproCount`); `DELETE /clients/{id}?messageText=…&graceTime=…` disconnects; `POST /clients/{id}/message` with `messageText` |
| Schedules | `GET /schedules`, `GET`, `PATCH` (edit, or run with `"status": "RUNNING"`), `DELETE /schedules/{id}`; `POST /schedules?source={id}` duplicates; `POST /schedules/backup`, `filemakerscript`, `message`, `scriptsequence`, `systemscript`, `verify` create. A schedule has `id` (text), `name`, `status` (`IDLE`, `RUNNING`), `enabled`, `lastError`, `lastRun`, `nextRun`, one timing object (`onceType`, `weeklyType` or `everyndaysType`) and one task object (`backupType`, `filemakerScriptType`, `messageType`, `scriptSequenceType`, `systemScriptType`, `verifyType`) |
| Web publishing | `GET`, `PATCH /fmdapi/config` turns the Data API on or off, and similar calls for OData, WebDirect and the others |
| Settings | `PATCH /server/config/general`: `cacheSize` (≥ 64), `maxFiles` (1–256), `maxProConnections` (0–2000), `maxPSOS` (0–500), `openDatabasesOnStart`, `onlyOpenLastOpenedDatabases`, `useSchedules`, `autostartDBS`, `autostartWPE`, `autostartAIServer`; `PATCH /server/config/security`: `requireSecureDB`. Each replies with the settings |
| Files | `GET /databases/{id}` downloads a file as `application/zip`; `POST /databases/upload` (multipart: `uploadFile`, `uploadDest`, `EARKey`, `saveEARKey`, `openOnServer`) uploads one and replies `database` `{filename, id, status}` |
| Messages | `POST /clients/{id}/message` with `messageText` (1–200 characters) replies `client` `{id}`, 404 for an unknown client |

The timing objects: `onceType` `{startTimeStamp}`; `weeklyType` `{daysOfTheWeek, startTimeStamp, endDate, repeatTask}`; `everyndaysType` `{startTimeStamp, dailyDays (1–999), endDate, repeatTask}`. `startTimeStamp` is `YYYY-MM-DDTHH:MM:SS`, `endDate` `YYYY-MM-DD`, `repeatTask` `{repeatInterval (MINUTES, HOURS), repeatFrequency (1–60), endTime HH:MM:SS}`. Task objects:

| Object | Fields |
|---|---|
| `backupType` | `resourceType` (`ALL_DB`, `DB_IN_FOLDER`, `SINGLE_DB`), `resource`, `backupTarget`, `maxBackups` (0–99), `clone`, `verify`, `cloneOnly` |
| `filemakerScriptType` | `resource`, `fmScriptName`, `fmScriptParam`, `fmScriptAccount`, `fmScriptPassword`, `autoAbort`, `timeout` (minutes, 0–1439) |
| `messageType` | `resourceType`, `resource`, `messageText` (1–200) |
| `verifyType` | `resourceType`, `resource`, `messageText`, `timeDelay` (0–60) |
| `systemScriptType` | `osScript`, `osScriptParam`, `runOSScriptsAsUser` `{osScriptAccount, osScriptPassword}`, `autoAbort`, `timeout` |

The reference lists many more calls (certificates, plug-ins, standby, licences, notifications…).

## 2. What basecraft-server does

### 2.1 The administrator

There is one server administrator, kept in a JSON file: a name and a password hash, never the password.

```
basecraft-server admin-password --user admin --file admin.json     (password on standard input)
basecraft-server --databases DIR --admin admin.json …
```

- The hash is PBKDF2-HMAC-SHA256 with a random 16-octet salt and 600 000 rounds, stored as `pbkdf2-sha256$<rounds>$<salt>$<hash>`. The comparison takes the same time whatever the name or password.
- The password needs at least 8 characters. Neither the password nor a whole token is ever logged: the log shows a token's first 6 characters.
- Without `--admin`, every Admin API login is refused.
- Not yet: more than one administrator, roles, lock-out after failed logins (SEC-05).

### 2.2 Transport and sessions

- The Admin API is on the HTTPS port, beside the Data API. Over plain HTTP it answers only clients on the same machine (loopback): elsewhere it answers 403.
- `POST /user/auth` returns a token of 64 hex digits from the system's secure random source. Tokens lapse after 15 minutes without use.
- Errors use FileMaker-style codes (to verify against FileMaker Server):

| Case | HTTP | `code` |
|---|---|---|
| Missing or wrong credentials | 401 | `212` |
| Missing, unknown, lapsed or ended token | 401 | `952` |
| Body not a JSON object, value not accepted | 400 | `960` |
| Unknown database id | 404 | `802` |
| Not possible in the current state | 409 | `3` |
| Call not supported (licences and the rest) | 501 | `3` |

### 2.3 Server

| Call | basecraft-server |
|---|---|
| `GET /server/metadata` | `serverName`, `serverID`, `productName`, `version` (field names to verify) |
| `GET /server/status` | `RUNNING` or `STOPPED` |
| `PATCH /server/status` | `STOPPED` closes every file and disconnects their clients; `RUNNING` opens every file again. While stopped, `OPENED` gets 409 |
| `GET`, `PATCH /server/config/general` | the `general` section of the settings ([settings.md](settings.md)): `cacheSize`, `maxFiles`, `maxProConnections` (0 for no limit), `maxPSOS`, the start-up switches, `useSchedules`. A `PATCH` checks every value against its bounds (one out of bounds or an unknown field: 400, code `960`, nothing changed), saves the settings file and answers the whole section. `maxProConnections` (`--max-clients`) applies at once to new logins; `useSchedules` false stops schedules from running at their times (Run Now still works; 409 when the server has no schedules); the rest apply at the next start |
| `GET`, `PATCH /server/config/security` | `requireSecureDB` (saved; no effect yet) |
| `GET`, `PATCH /fmdapi/config` | `enabled`, saved in the settings. Turned off, every Data API call gets HTTP 503 with code `3` (FileMaker Server's reply to verify) |
| `POST /server/backup` | basecraft-server's own, not in FileMaker Server's API (used by `fmsadmin backup`): backs up now into the default backup folder every hosted file, or those of `databases`, with `keep`, `clone`, `verify`; answers `folder`, `databases` and `failed` |

The network access settings of [security.md](security.md) (address lists, idle time) are in the settings file's `security` section, read at start: their Admin API calls' fields are not in the public documentation.

### 2.4 Databases

- `GET /databases` lists the hosted files: `status` is `NORMAL` (open), `PAUSED` or `CLOSED` (spelling to verify), `clients` counts the FileMaker Pro sessions that have the file open, `enabledExtPrivileges` the extended privileges given to at least one privilege set, `folder` the database folder as a `filewin:/` or `filelinux:` path. Encrypted files are not hosted yet, so `isEncrypted` is false.
- `PATCH /databases/{id}`: `OPENED`, `PAUSED`, `RESUMED` and `CLOSED` follow HOST-01's states; `FLUSHED` succeeds on an open or paused file (every commit is already on disk); `PRESNAPSHOT` gets 400. The call returns once it is done. `messageText` is logged.
- **Close.** The file stops taking commands, and every FileMaker Pro session that has it open is disconnected as in §2.5. Its Data API sessions get errors until it opens again. A session that tries to open it gets "file not found".
- `PATCH /databases` does the same for every file and lists each one's new status. A file whose state does not allow the change is left as it is.
- **Download.** `GET /databases/{id}` sends the file as of its last commit, read under its store lock (clients go on working), in a zip archive holding `<name>.fmp12`, stored without compression. Files of 4 GB or more are refused (500).
- **Upload.** `POST /databases/upload` takes the `uploadFile` part of a `multipart/form-data` body. `uploadDest` must name the database folder (empty, `Databases`, or the folder's path). The file must open with BaseCraft's reader; it is written into the database folder under its own name (folder parts dropped), never over an existing file (409). It is hosted from the next start: the reply's `status` is `CLOSED` and `id` empty. An `EARKey` (encrypted file) gets 501. The body limit is `--max-body-mb`.
- **Removal.** `DELETE /databases/{id}` needs a closed file (409 otherwise). The file moves into `Removed_by_admin/` inside the database folder, under a new name (`Name 2.fmp12`…) if that one is taken. Nothing is deleted, and nothing moves outside the database folder. The file is no longer listed or opened. Hosting it again means moving it back and restarting.

### 2.5 Clients

- `GET /clients` lists the FileMaker Pro sessions connected on port 5003: `id` is the connection id, `userName` the user name sent at login, `computerName` and `appVersion` come from `Connect`, `guestFiles` lists the open files with the account and privilege set of each. `fmproCount` counts them; the other counts are 0. Data API sessions are not listed.
- `DELETE /clients/{id}` sends a GIOP CloseConnection, closes the TCP connection and ends the session: its locks go, and its connection id is refused afterwards, so it cannot resume ([notifications.md](../protocol/notifications.md) §5). With `graceTime` (seconds) this happens after that delay. FileMaker Pro may then connect again by itself, as after an idle disconnect ([security.md](security.md)).
- `POST /clients/{id}/message` checks the text (1 to 200 characters) and the client (404 if not connected), logs the message and replies `client` `{id}`. The message is not shown in FileMaker Pro: how FileMaker Server delivers it over the back channel was not captured. The `messageText` of a disconnection is logged the same way.

### 2.6 Schedules

The schedule file of [backups.md](backups.md) §3 (`--schedules FILE`) stays the only store. Each call reads it, each change rewrites it (written to a temporary file, then renamed) and the scheduler reads it again. A change the scheduler would refuse, such as a duplicate name, gets 400 and the file is left unchanged. Each schedule gets an `id` key in the file; schedules written by hand get one the first time the API reads the file. Without a schedule file the calls get 409.

How the API fields (§1.3) map onto the file:

| API | File |
|---|---|
| `id` (text), `name`, `enabled` | `id` (a number), `name`, `enabled` |
| `startTimeStamp` of the timing object | `start` (the date) and `at` (the time, to the minute) |
| `onceType` | `once: true` |
| `weeklyType.daysOfTheWeek` (`MON`, `TUE`…) | `days` |
| `everyndaysType.dailyDays` | `every_days` (none for 1), no `days` |
| `endDate` (`""` removes it) | `end` |
| `repeatTask.repeatFrequency`, `repeatInterval` (`MINUTES`, `HOURS`), `endTime` | `every_minutes`, `until` |
| `resourceType` `ALL_DB` or `DB_IN_FOLDER` / `SINGLE_DB` with `resource` | no `databases` (every file) / `databases` with the file name (the last part of the path) |
| `backupType.maxBackups`, `backupTarget` (`""`: the default folder), `clone`, `verify` | `backup.keep`, `to`, `clone`, `verify` |
| `filemakerScriptType.resource`, `fmScriptName`, `fmScriptAccount`, `fmScriptPassword`, `fmScriptParam`, `timeout`, `autoAbort` | `script.database`, `script`, `account`, `password`, `parameter`, `time_limit_minutes`, `abort` |
| `verifyType` | `verify` |
| `messageType.messageText` | `message.text` |
| `systemScriptType.osScript`, `osScriptParam`, `timeout`, `autoAbort` | `system_script.script`, `parameter`, `time_limit_minutes`, `abort` |

- `POST /schedules/backup`, `filemakerscript`, `message`, `systemscript` and `verify` create a schedule; the task object of the kind is required (400). `scriptsequence` gets 501; another kind 404.
- `POST /schedules?source={id}` duplicates a schedule under the name `<name> copy` (FileMaker Server's name to verify).
- `PATCH /schedules/{id}` changes the fields given; a timing object replaces the whole timing. With `"status": "RUNNING"` it then runs the schedule at once and returns when it ends.
- `DELETE /schedules/{id}` removes it from the file.
- Replies give `status` `IDLE` and `lastError` 0; `lastRun` and `nextRun` are not given. The script password is written to the file but never returned.
- `systemScriptType.runOSScriptsAsUser` gets 400: system scripts run as the server's user ([backups.md](backups.md) §3.4). `verifyType.messageText` and `timeDelay` and `sendEmail` are ignored.

### 2.7 Not supported

Licences, certificates, plug-ins, standby, notifications, the other web publishing switches, script sequence schedules and the other setting groups get 501.
