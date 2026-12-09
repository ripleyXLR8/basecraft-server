# Admin API (API-03) and the server administrator (SEC-05)

The FileMaker Admin API v2 lets a script or tool administer the server over HTTPS. First what FileMaker Server 26 does, from the public Claris documentation; then what basecraft-server does. Nothing here was compared with a running FileMaker Server: its Admin API needs administrator credentials. Points the public documentation leaves open are marked (to verify).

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
| Schedules | `GET /schedules`, `GET`, `PATCH` (edit or run), `DELETE /schedules/{id}`, `POST /schedules/backup`, `/schedules/filemakerscript` and other kinds; fields such as `startTimeStamp`, `filemakerScriptType` with `fmScriptAccount` and `fmScriptPassword` |
| Web publishing | `GET`, `PATCH /fmdapi/config` turns the Data API on or off, and similar calls for OData, WebDirect and the others |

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
| Every `GET`, except the role list and the certificate | nothing |
| `PATCH`, `DELETE /databases…`, `DELETE /clients/…` | `db_pri` |
| Schedule changes | `sched_pri`; or `sched_backup_pri` for backup schedules, `sched_script_pri` for script schedules |
| Server status, settings, roles, root administrator, certificates | the root administrator only |

A role whose `homeFolder` is not empty sees only the databases whose folder (as `GET /databases` shows it, `filewin:/…` or `filelinux:…`) starts with it; the others are neither listed nor reachable by id. A refused call gets 403 with code `9`.

- **Lock-out.** After 5 failed logins in a row with the same name (each within 15 minutes of the one before; `--lockout` and `--lockout-minutes` change both, as for FileMaker Pro clients, [security.md](security.md) §2.7), that name gets 401 with code `214` ("Too many login attempts"), right password or not, until 15 minutes after its last failure. Other names are not affected.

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
| `PATCH /server/status` | `STOPPED` closes every file and disconnects their clients; `RUNNING` opens every file again. While stopped, `OPENED` gets 409 |
| `GET /server/config/general` | `maxFiles` 256, `maxProConnections` (`--max-clients`, 0 for no limit), `useSchedules` (a schedule file or a backup folder was given), the start-up switches. Read only: `PATCH` is not supported |
| `GET /server/config/security` | `requireSecureDB` false (to verify). Read only |
| `GET`, `PATCH /fmdapi/config` | `enabled`. Turned off, every Data API call gets HTTP 503 with code `3` (FileMaker Server's reply to verify). Back on at each start |

The network access settings of [security.md](security.md) (address lists, idle time) stay on the command line: their Admin API calls' fields are not in the public documentation.

### 2.4 Databases

- `GET /databases` lists the hosted files: `status` is `NORMAL` (open), `PAUSED` or `CLOSED` (spelling to verify), `clients` counts the FileMaker Pro sessions that have the file open, `enabledExtPrivileges` the extended privileges given to at least one privilege set, `folder` the database folder as a `filewin:/` or `filelinux:` path. `isEncrypted`, `hasSavedDecryptKey` and `decryptHint` describe encrypted files (SEC-04).
- `PATCH /databases/{id}`: `OPENED`, `PAUSED`, `RESUMED` and `CLOSED` follow HOST-01's states; `FLUSHED` succeeds on an open or paused file (every commit is already on disk); `PRESNAPSHOT` gets 400. The call returns once it is done. `messageText` is logged.
- **Encrypted files** (SEC-04, [security.md](security.md) §2.8). `OPENED` takes `key`, the encryption password, and `saveKey`: `true` writes it to the key file (`--ear-keys`, 400 without one), `false` removes it from there. Without `key` the saved password is used; with neither, or with a wrong one, the call gets 400 and the file stays closed (the reference says FileMaker Server answers 0 even for a wrong key; basecraft-server says so instead). `PATCH /databases` with `OPENED` leaves encrypted files it cannot open closed.
- **Close.** The file stops taking commands, and every FileMaker Pro session that has it open is disconnected as in §2.5. Its Data API sessions get errors until it opens again. A session that tries to open it gets "file not found".
- `PATCH /databases` does the same for every file and lists each one's new status. A file whose state does not allow the change is left as it is.
- **Removal.** `DELETE /databases/{id}` needs a closed file (409 otherwise). The file moves into `Removed_by_admin/` inside the database folder, under a new name (`Name 2.fmp12`…) if that one is taken. Nothing is deleted, and nothing moves outside the database folder. The file is no longer listed or opened. Hosting it again means moving it back and restarting.

### 2.5 Clients

- `GET /clients` lists the FileMaker Pro sessions connected on port 5003: `id` is the connection id, `userName` the user name sent at login, `computerName` and `appVersion` come from `Connect`, `guestFiles` lists the open files with the account and privilege set of each. `fmproCount` counts them; the other counts are 0. Data API sessions are not listed.
- `DELETE /clients/{id}` sends a GIOP CloseConnection, closes the TCP connection and ends the session: its locks go, and its connection id is refused afterwards, so it cannot resume ([notifications.md](../protocol/notifications.md) §5). With `graceTime` (seconds) this happens after that delay. FileMaker Pro may then connect again by itself, as after an idle disconnect ([security.md](security.md)).
- `messageText` is logged but not shown in FileMaker Pro, and `POST /clients/{id}/message` gets 501: how FileMaker Server delivers a message to a client was not captured.

### 2.6 Schedules

The schedule file of [backups.md](backups.md) §3 (`--schedules FILE`) stays the only store. Each call reads it, each change rewrites it (written to a temporary file, then renamed) and the scheduler reads it again. A change the scheduler would refuse, such as a duplicate name, gets 400 and the file is left unchanged. Each schedule gets an `id` key in the file; schedules written by hand get one the first time the API reads the file. Without a schedule file the calls get 409.

How the API fields map onto the file (field names to verify):

| API | File |
|---|---|
| `id`, `name`, `enabled` | the same |
| `startTimeStamp` (`YYYY-MM-DD HH:MM:SS`; only the time is kept) | `at` |
| `daily` | no `days` (every day) |
| `weekly.daysOfTheWeek` (`MON`, `TUE`…) | `days` |
| `repeatTask.repeatFrequency`, `repeatInterval` (`MINUTES`, `HOURS`), `endTime` | `every_minutes`, `until` |
| `backupType.maxBackups`, `backupTarget`, `clone`, `verify`, `databases`; `resourceType` `ALL_DB` | `backup.keep`, `to`, `clone`, `verify`, `databases`; no `databases` |
| `filemakerScriptType.resource`, `fmScriptName`, `fmScriptAccount`, `fmScriptPassword`, `fmScriptParam`, `timeLimit`, `autoAbort` | `script.database`, `script`, `account`, `password`, `parameter`, `time_limit_minutes`, `abort` |

- `POST /schedules/backup` and `/schedules/filemakerscript` create a schedule; the other kinds get 501.
- `PATCH /schedules/{id}` changes the fields given. With `"status": "RUNNING"` (to verify) it then runs the schedule at once and returns when it ends.
- `DELETE /schedules/{id}` removes it from the file.
- The script password is written to the file, as for a schedule written by hand, but never returned by the API.

### 2.7 Certificates (SEC-02)

With a certificate folder (`--certs DIR`, [security.md](security.md) §3), the root administrator has:

| Call | basecraft-server |
|---|---|
| `GET /server/certificate/info` | `certificate`: `subjectName`, `issuerName`, and (ours) `expirationDate` (UTC) and `expired` |
| `PATCH /server/certificate/csr` | `subject`: base64 of `/CN=host/O=…/OU=…/C=…/ST=…/L=…`; `ecparam` `prime256v1` (default) or `secp384r1` (`secp521r1`: 400). Makes a key and a signing request in the folder and returns the request as `csr` (PEM). The key is not encrypted with `password` |
| `PATCH /server/certificate/import` | `certificate`, `privateKey` (optional after a signing request made here: that key is used), `intermediateCertificates`, `expiredCertificate`. The key must fit the certificate, and an expired certificate needs `expiredCertificate: true`; otherwise 400. The certificate is presented at once, on port 5003 and the HTTPS port: a renewal is the same call. An encrypted private key gets 400 |
| `DELETE /server/certificate/delete` | removes the imported certificate: a self-signed one is presented; 404 if there was none |

Without `--certs` these calls get 409. `importcertfiles` (multipart) and the Let's Encrypt calls get 501.

### 2.8 Not supported

Licences, plug-ins, standby, notifications, the other web publishing switches, uploading and downloading databases, and setting changes other than those above get 501.
