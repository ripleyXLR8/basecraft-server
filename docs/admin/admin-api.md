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
- A token lapses 15 minutes after the last call that used it (in basecraft-server, after the end of that call: one that waits for a grace time does not lose it), or when `DELETE /user/auth/{token}` ends it. Each login opens a new session.

### 1.3 Calls

| Area | Calls |
|---|---|
| Server | `GET /server/metadata`; `GET`, `PATCH /server/status` (`RUNNING`, `STOPPED`; `messageText`, `graceTime`); `GET /server/config/general` (`maxFiles`, `maxProConnections`, `useSchedules`, …); `GET /server/config/security` |
| Databases | `GET /databases` (per file: `id`, `filename`, `folder`, `size`, `status`, `clients`, `enabledExtPrivileges`, `isEncrypted`, …; with `totalDBCount`, `openDBCount`); `PATCH /databases/{id}` and `PATCH /databases` with `status` `OPENED`, `PAUSED`, `RESUMED`, `CLOSED`, `FLUSHED` or `PRESNAPSHOT` and `messageText`; `DELETE /databases/{id}` removes a file from hosting. The documentation calls these asynchronous: confirm with `GET /databases`. In the list, `Normal` means open |
| Clients | `GET /clients` (per client: `id`, `userName`, `computerName`, `ipaddress`, `appType`, `appVersion`, `connectTime`, `guestFiles[]`, …; counts per kind such as `fmproCount`); `DELETE /clients/{id}?messageText=…&graceTime=…` disconnects; `POST /clients/{id}/message` with `messageText` |
| Schedules | `GET /schedules`, `GET`, `PATCH` (edit, or run with `"status": "RUNNING"`), `DELETE /schedules/{id}`; `POST /schedules?source={id}` duplicates; `POST /schedules/backup`, `filemakerscript`, `message`, `scriptsequence`, `systemscript`, `verify` create. A schedule has `id` (text), `name`, `status` (`IDLE`, `RUNNING`), `enabled`, `lastError`, `lastRun`, `nextRun`, one timing object (`onceType`, `weeklyType` or `everyndaysType`) and one task object (`backupType`, `filemakerScriptType`, `messageType`, `scriptSequenceType`, `systemScriptType`, `verifyType`) |
| Web publishing | `GET`, `PATCH /fmdapi/config` turns the Data API on or off, and similar calls for OData, WebDirect and the others |
| Settings | `PATCH /server/config/general`: `cacheSize` (≥ 64), `maxFiles` (1–256), `maxProConnections` (0–2000), `maxPSOS` (0–500), `openDatabasesOnStart`, `onlyOpenLastOpenedDatabases`, `useSchedules`, `autostartDBS`, `autostartWPE`, `autostartAIServer`; `PATCH /server/config/security`: `requireSecureDB`, `denyGuestAndAutoLogin`. Each replies with the settings |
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

### 2.1 The administrators

The root administrator and the administrator roles are kept in one JSON file: names and password hashes, never a password.

```
basecraft-server admin-password --user admin --file admin.json     (password on standard input)
basecraft-server --databases DIR --admin admin.json …
```

- The hash is PBKDF2-HMAC-SHA256 with a random 16-octet salt and 600 000 rounds, stored as `pbkdf2-sha256$<rounds>$<salt>$<hash>`. The comparison takes the same time whatever the name or password.
- The password needs at least 8 characters. Neither the password nor a whole token is ever logged: the log shows a token's first 6 characters.
- Without `--admin`, every Admin API login is refused.
- `admin-password` writes the root administrator and keeps the roles already in the file.
- **Roles** (public Claris documentation, `/server/adminrole`). Each role is an administrator of its own: a name, a password (hashed like the root's), a home folder and privileges. It logs in with `POST /user/auth` like the root administrator. The file holds them under `"roles"`: `{"id", "name", "password": <hash>, "homeFolder", "privileges": [...], "xauthGroup"}`.

| Call | basecraft-server |
|---|---|
| `GET /server/adminrole` | the roles: `id`, `name`, `homeFolder`, `privileges`, `xauthGroup`; never a password |
| `POST /server/adminrole` | `name`, `password` (at least 8 characters), `homeFolder` required; `db_pri`, `sched_pri`, `sched_backup_pri`, `sched_verify_pri`, `sched_script_pri`, `log_pri`; a name already used (the root's included) gets 400. Returns the roles |
| `PATCH /server/adminrole` | `id` and the fields to change |
| `DELETE /server/adminrole` | `names` and/or `ids` (JSON body); a role's tokens stop working at once |
| `POST /server/rootadmin` | `newUsername`, `newPassword`, with `currentUsername` and `currentPassword`; wrong current ones: 401. The reply never carries the password (the reference's example echoes it) |

The privilege names in a role's `privileges` are `DATABASE`, `SCHEDULE`, `SCHEDULE_BACKUP`, `SCHEDULE_VERIFY`, `SCHEDULE_SCRIPT` and `LOG` (only `SCHEDULE_BACKUP` appears in the reference; the others to verify).

What a role may do:

| Calls | Needs |
|---|---|
| Every `GET`, except the role list, the certificate and a database download | nothing |
| `PATCH`, `DELETE /databases…`, `GET /databases/{id}` (download), `DELETE /clients/…`, `POST /clients/{id}/message` | `db_pri` |
| `POST /databases/upload` | `db_pri`, and a home folder that is empty or holds the database folder |
| Schedule changes | `sched_pri`; or `sched_backup_pri` for backup schedules, `sched_script_pri` for script schedules (verify, message and system-script schedules need `sched_pri`) |
| Server status, settings, roles, root administrator, certificates | the root administrator only |

A role whose `homeFolder` is not empty sees only the databases whose folder (as `GET /databases` shows it, `filewin:/…` or `filelinux:…`) is it or is inside it (`…/Data` does not cover `…/Data2`), additional database folders included; the others are neither listed nor reachable by id. Of the clients, it sees, disconnects and sends messages to those with one of its files open, and only its files are listed for them. `POST /databases/upload` needs a home folder that holds the main database folder. A refused call gets 403 with code `9`.

- **Lock-out.** After 5 failed logins in a row with the same name (each within 5 minutes of the one before; `--lockout` and `--lockout-minutes` change both, as for FileMaker Pro clients, [security.md](security.md) §2.7), that name gets 401 with code `214` ("Too many login attempts"), right password or not, until 5 minutes after its last failure. Other names are not affected.

### 2.2 Transport and sessions

- The Admin API is on the HTTPS port, beside the Data API. Over plain HTTP it answers only clients on the same machine (loopback): elsewhere it answers 403.
- `POST /user/auth` returns a token of 64 hex digits from the system's secure random source. Tokens lapse after 15 minutes without use.
- Errors use FileMaker-style codes (to verify against FileMaker Server):

| Case | HTTP | `code` |
|---|---|---|
| Missing or wrong credentials | 401 | `212` |
| Name locked out after failed logins | 401 | `214` |
| A role without the privilege | 403 | `9` |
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
| `PATCH /server/status` | `STOPPED` closes every file and disconnects their clients, after `graceTime` seconds (a whole number, as a number or text; 0 when absent, FileMaker Server's default to verify; anything else: 400, code `960`, nothing closed) or as soon as no client has a file open; `messageText` is logged; `RUNNING` opens every file again. While stopped, `OPENED` gets 409 |
| `GET`, `PATCH /server/config/general` | the `general` section of the settings ([settings.md](settings.md)): `cacheSize`, `maxFiles`, `maxProConnections` (0 for no limit), `maxPSOS`, the start-up switches, `useSchedules`. A `PATCH` checks every value against its bounds (one out of bounds or an unknown field: 400, code `960`, nothing changed), saves the settings file and answers the whole section. `maxProConnections` (`--max-clients`) applies at once to new logins; `useSchedules` false stops schedules from running at their times (Run Now still works; 409 when the server has no schedules); the rest apply at the next start |
| `GET`, `PATCH /server/config/security` | `requireSecureDB`: password-protected databases only ([settings.md](settings.md)); applies to the next open. `denyGuestAndAutoLogin`: guest and automatic login denied ([security.md](security.md) §2.9), applied at once. Other fields: 400 |
| `GET`, `PATCH /fmdapi/config` | `enabled`, saved in the settings. Turned off, every Data API call gets HTTP 503 with code `3` (FileMaker Server's reply to verify) |
| `POST /server/backup` | basecraft-server's own, not in FileMaker Server's API (used by `fmsadmin backup`): backs up now into the default backup folder, or `folder` (an absolute path, `filewin:/…` and `filelinux:…` included), every hosted file, or those of `databases`, with `keep`, `clone`, `verify`; answers `folder`, `databases` and `failed` |
| `DELETE /server/backup` | ours (`fmsadmin cancel backup`): cancels the running backup; answers `cancelled` (false when none runs) |
| `POST /server/verify` | ours (`fmsadmin verify`): the consistency check of each open or paused file, or those of `databases`; answers `databases` (checked) and `failed` |

The network access settings of [security.md](security.md) (address lists, idle time) are in the settings file's `security` section, read at start: their Admin API calls' fields are not in the public documentation.

### 2.4 Databases

- `GET /databases` lists the hosted files: `status` is `NORMAL` (open), `PAUSED` or `CLOSED` (spelling to verify), `clients` counts the FileMaker Pro sessions that have the file open, `enabledExtPrivileges` the extended privileges given to at least one privilege set, `folder` the database folder as a `filewin:/` or `filelinux:` path. `isEncrypted`, `hasSavedDecryptKey` and `decryptHint` describe encrypted files (SEC-04).
- `PATCH /databases/{id}`: `OPENED`, `PAUSED`, `RESUMED` and `CLOSED` follow HOST-01's states; `FLUSHED` succeeds on an open or paused file (every commit is already on disk); `PRESNAPSHOT` gets 400. The call returns once it is done. `CLOSED` waits up to `graceTime` seconds (0 by default; checked as for `PATCH /server/status`) for the clients to close the file themselves. The scripts still running on the file then end before their next step ([scripts.md](../protocol/scripts.md) §5), one a client waits for included; `STOPPED` does the same. While a client waits for a script, it counts in `clients` for every file, and a file closed meanwhile waits for it as for a client of its own. `messageText` is logged.
- **Encrypted files** (SEC-04, [security.md](security.md) §2.8). `OPENED` takes `key`, the encryption password, and `saveKey`: `true` writes it to the key file (`--ear-keys`, 400 without one), `false` removes it from there. Without `key` the saved password is used; with neither, or with a wrong one, the call gets 400 and the file stays closed (the reference says FileMaker Server answers 0 even for a wrong key; basecraft-server says so instead). `PATCH /databases` with `OPENED` leaves encrypted files it cannot open closed.
- **Close.** The file stops taking commands, and every FileMaker Pro session that has it open is disconnected as in §2.5. Its Data API sessions get errors until it opens again. A session that tries to open it gets "file not found".
- `PATCH /databases` does the same for every file and lists each one's new status. A file whose state does not allow the change is left as it is.
- **Download.** `GET /databases/{id}` sends the file as of its last commit, read under its store lock (clients go on working), in a zip archive holding `<name>.fmp12`, stored without compression. An encrypted file is sent as it is on disk, encrypted, open or not. Files of 4 GB or more are refused (500).
- **Upload.** `POST /databases/upload` takes the `uploadFile` part of a `multipart/form-data` body. `uploadDest` must name the database folder (empty, `Databases`, or the folder's path). The file must open with BaseCraft's reader; it is written into the database folder under its own name (folder parts dropped), never over an existing file, nor under the name of a hosted file in any database folder, in any case (409). The running server hosts it at once, like a file dropped into the folder (HOST-01): closed, or opened when `openOnServer` is `true` (the reference's default is `false`). The reply's `database` gives its `filename`, `id` and `status` (`CLOSED` or `NORMAL`). An `EARKey` (encrypted file) gets 501. The body limit is `--max-body-mb`.
- **Removal.** `DELETE /databases/{id}` needs a closed file (409 otherwise). The file moves into `Removed_by_admin/` inside the database folder, under a new name (`Name 2.fmp12`…) if that one is taken. Nothing is deleted, and nothing moves outside the database folder. The file is no longer listed or opened. Hosting it again means moving it back and restarting.

### 2.5 Clients

- `GET /clients` lists the FileMaker Pro sessions connected on port 5003: `id` is the connection id, `userName` the user name sent at login, `computerName` and `appVersion` come from `Connect`, `guestFiles` lists the open files with the account and privilege set of each. `fmproCount` counts them; the other counts are 0. Data API sessions are not listed.
- `DELETE /clients/{id}` sends a GIOP CloseConnection, closes the TCP connection and ends the session: its locks go, and its connection id is refused afterwards, so it cannot resume ([notifications.md](../protocol/notifications.md) §5). With `graceTime` (seconds, checked as for `PATCH /server/status`) this happens after that delay. FileMaker Pro 26 does connect again by itself at its next action and logs in with the account it used, so the user sees nothing (checked); FileMaker Server's own disconnection message, which would close the file in the client, was not captured.
- `POST /clients/{id}/message` checks the text (1 to 200 characters) and the client (404 if not connected), logs the message and replies `client` `{id}`. The message is not shown in FileMaker Pro: how FileMaker Server delivers it over the back channel was not captured. The `messageText` of a disconnection is logged the same way.

### 2.6 Schedules

The schedule file of [backups.md](backups.md) §3 (`--schedules FILE`) stays the only store. Each call reads it, each change rewrites it (written to a temporary file, then renamed) and the scheduler reads it again. A change the scheduler would refuse, such as a duplicate name, gets 400 and the file is left unchanged; a wrong schedule elsewhere in the file does not prevent it. Each schedule gets an `id` key in the file; schedules written by hand get one the first time the API reads the file. Without a schedule file the calls get 409.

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
| `backupType.maxBackups`, `backupTarget` (`""`: the default folder; an absolute path, `filewin:/D:/…` and `filelinux:/…` included, else 400), `clone`, `verify` | `backup.keep`, `to`, `clone`, `verify` |
| `filemakerScriptType.resource`, `fmScriptName`, `fmScriptAccount`, `fmScriptPassword`, `fmScriptParam`, `timeout`, `autoAbort` | `script.database`, `script`, `account`, `password`, `parameter`, `time_limit_minutes`, `abort` |
| `verifyType` | `verify` |
| `messageType.messageText` | `message.text` |
| `systemScriptType.osScript`, `osScriptParam`, `timeout`, `autoAbort` | `system_script.script`, `parameter`, `time_limit_minutes`, `abort` |
| `scriptSequenceType.resource`, `fmScriptName`, `fmScriptAccount`, `fmScriptPassword`, `fmScriptParam`, `osScript`, `osScriptParam`, `osScript2`, `osScriptParam2`, `timeout`, `autoAbort` | `sequence.database`, `script`, `account`, `password`, `parameter`, `pre_script` (the file name: the last part of the path), `pre_parameter`, `post_script` (likewise), `post_parameter`, `time_limit_minutes`, `abort` ([backups.md](backups.md) §3.5) |

- `POST /schedules/backup`, `filemakerscript`, `message`, `scriptsequence`, `systemscript` and `verify` create a schedule; the task object of the kind is required (400), and a script sequence needs `osScript` or `osScript2` (400); another kind 404. `osScript` and `osScriptParam` are the pre-processing script and its parameter, `osScript2` and `osScriptParam2` the post-processing ones, as the API reference names them.
- `POST /schedules?source={id}` duplicates a schedule under the name `<name> copy` (FileMaker Server's name to verify).
- `PATCH /schedules/{id}` changes the fields given; a timing object replaces the whole timing. With `"status": "RUNNING"` it then starts the schedule. A run that fails within 10 seconds gets 500, code `3`; otherwise the reply comes when the run ends, after 10 seconds at most, with `status` `RUNNING` in both cases. A longer run goes on by itself: `GET /schedules/{id}` shows `RUNNING` until it ends, then its `lastError`. When its last run goes on it is not started again: 409 (what FileMaker Server answers in these cases: to verify). The other schedule calls answer meanwhile. An `endTime` that is not a time, or is before the time of `startTimeStamp`, gets 400.
- `DELETE /schedules/{id}` removes it from the file.
- Replies give `status` (`RUNNING` or `IDLE`), `lastRun` (the start of the last run), `lastError` (0, or -1 when that run failed: `Event.log` says why) and `nextRun` (absent when the schedule is disabled, will not run again, or schedules are turned off). `lastRun` and `lastError` cover the time since the server started, scheduled runs included. The times are local, `YYYY-MM-DDTHH:MM:SS`; that format and the error codes are (to verify). The script password is written to the file but never returned.
- `runOSScriptsAsUser` (system scripts and script sequences) gets 400: system scripts run as the server's user ([backups.md](backups.md) §3.4).
- Script sequences run system scripts: an administrator role needs the general schedule privilege to create, change or delete one, not only the script schedule privilege. `verifyType.messageText` and `timeDelay` are ignored. `sendEmail` (addresses separated by commas) is the schedule file's `send_email` ([backups.md](backups.md) §3.6).

### 2.7 Certificates (SEC-02)

With a certificate folder (`--certs DIR`, [security.md](security.md) §3), the root administrator has:

| Call | basecraft-server |
|---|---|
| `GET /server/certificate/info` | `certificate`: `subjectName`, `issuerName`, and (ours) `expirationDate` (UTC) and `expired` |
| `PATCH /server/certificate/csr` | `subject`: base64 of `/CN=host/O=…/OU=…/C=…/ST=…/L=…`; `ecparam` `prime256v1` (default) or `secp384r1` (`secp521r1`: 400). Makes a key and a signing request in the folder and returns the request as `csr` (PEM). The key is stored encrypted with the server's secret ([security.md](security.md) §3), not with `password` |
| `PATCH /server/certificate/import` | `certificate`, `privateKey` (optional after a signing request made here: that key is used), `password` (of an encrypted `privateKey`, PKCS #8), `intermediateCertificates`, `expiredCertificate`. The key must fit the certificate, and an expired certificate needs `expiredCertificate: true`; otherwise 400. The certificate is presented at once, on port 5003 and the HTTPS port: a renewal is the same call. An encrypted private key without its password, or with a wrong one, gets 400; the password is never logged |
| `DELETE /server/certificate/delete` | removes the imported certificate: a self-signed one is presented; 404 if there was none |

Without `--certs` these calls get 409. `importcertfiles` (multipart) and the Let's Encrypt calls get 501.

### 2.8 Not supported

Licences, plug-ins, standby, notifications, the other web publishing switches and the other setting groups get 501. Messages to clients are checked and logged, not shown in FileMaker Pro (§2.5).
