# Progress

Last updated: 2026-12-04.

**First goal:** a real FileMaker Pro 26 client opens a file hosted by basecraft-server, edits a record and commits it. This goal is milestone NET-17 below.

| Measure | Count |
|---|---|
| Documented | 24 of 35 milestones |
| Implemented | 19 of 35 |
| Verified with FileMaker Pro 26 | 19 of 35 |

```
Documented   ▓▓▓▓▓▓▓▓▓▓▓▓▓▓░░░░░░  24/35
Implemented  ▓▓▓▓▓▓▓▓▓▓▓░░░░░░░░░  19/35
Verified     ▓▓▓▓▓▓▓▓▓▓▓░░░░░░░░░  19/35
```

## What each column means

| Column | Values |
|---|---|
| **Documented** | ⬜ not yet · 🟡 partial · 🚧 in progress · ✅ documented. The source is in brackets. **Capture:** observed on the wire or on a running FileMaker Server. **Public doc:** from Claris's published references. |
| **Code** | ⬜ not started · 🚧 in progress · ✅ done (unit and integration tests pass). |
| **FileMaker Pro** | ⬜ not checked · ✅ checked against a real FileMaker Pro 26 client. |
| **Prio** | 1 = needed for the first goal, 4 = last. |

Protocol documentation, in our own words: [docs/protocol/](protocol/).

## Hosting protocol: FileMaker Pro ↔ server (port 5003)

| Milestone | Prio | Documented | Code | Tests | FileMaker Pro |
|---|---|---|---|---|---|
| NET-01 Transport and framing (GIOP/CDR) | 1 | ✅ capture | 🚧 most done; fragmented replies to do | 13 | ✅ |
| NET-02 Handshake and version | 1 | ✅ capture | ✅ Connect, Disconnect, Tickle, Perform; Notify called by the host; Reconnect | 5 | ✅ |
| NET-03 List of hosted files | 1 | ✅ capture | ✅ | 1 | ✅ |
| NET-04 Authentication | 1 | ✅ capture, with test vectors | ✅ host-level and per-file keys, check against the file's accounts and `fmapp`; lock-out after failures to do | 4 | ✅ |
| NET-05 Open and close a file | 1 | ✅ capture | ✅ | 2 | ✅ |
| NET-06 Schema (tables, fields, layouts, scripts) | 1 | ✅ capture ([schema.md](protocol/schema.md)) | ✅ tree entries served as the file stores them; schema edits: uploads (replace, set, remove), `UPDATE_TABLE` pending field changes, catalogue ids, cache checks; stored calculations computed for existing records ([schema.md](protocol/schema.md) §4.1) | 10 | ✅ |
| NET-07 Read records, found sets | 1 | ✅ capture | ✅ records, lists, found sets from QUERY programs (find.md) | 3 | ✅ |
| NET-08 Edit and record locking | 1 | ✅ capture, two clients ([notifications.md](protocol/notifications.md)) | ✅ per-key locks across connections, refusal 8003 naming the holder; intent locks on ancestors to do | 3 | ✅ |
| NET-09 Create, delete, transactions | 2 | ✅ capture | ✅ commits written in place (changed leaves, record-id set entries and index keys only; full rewrite as fallback), atomic save; large tables (40 000 records: record-id set in pieces, 2- and 3-octet record keys) | 3 | ✅ |
| NET-10 Change notifications to other clients | 2 | ✅ capture ([notifications.md](protocol/notifications.md)) | ✅ `Notify` on the client's own connection for record and structure changes, 250 ms coalescing | 3 | ✅ |
| NET-11 End of session, reconnection | 1 | ✅ capture | ✅ close and connection loss release locks; a session resumes on a new TCP connection with its connection id; `Reconnect` | 2 | ✅ |
| NET-12 Containers and streaming | 3 | ✅ capture ([containers.md](protocol/containers.md)): insert, show, export, replace, delete inside the file, open and secure external storage, large files over the HTTPS port; clearing (Set Field, Delete key), replace and record delete with their use counts, external files deleted at 0, uploads left by a session; thumbnails and streaming never used by FileMaker Pro 26 in these sessions | ✅ `UPLOAD_BINARY` (data or HTTPS upload), use counts, `VERIFY_CONTAINER`, `DOWNLOAD_FILE`, `DOWNLOAD_LIST` kind 1, long downloads in pieces, HTTPS port (file list, upload folders, uploads); external files deleted when unused, `_1` names for a second file of the same name, uploads never named removed at session end and server start; thumbnails and streaming URLs to do | 6 | ✅ insert, picture shown, export byte-identical (54 KB to 12 MB), replace and delete persist after closing and reopening; clear (Set Field, Delete key), replace and record delete remove the open and secure files |
| NET-13 Find, sort, summaries, value lists and scripts run on the server | 2 | ✅ capture: finds, summaries and value lists ([find.md](protocol/find.md) §6, §8); sort, sub-summaries and `GetSummary` are client side (§7); Perform Script on Server is `0x1E`; weighted, sub-totaled and restarted summaries not captured | ✅ find, projection and join steps over the indexes (missing indexes computed), unstored calculations evaluated on the host, date patterns, summary steps (every kind; weighted, sub-totaled and restarted ones as plain), value-list steps (one or two fields, multi-line text, long lists in parts); all 144 captured programs answered like FileMaker Server; Perform Script on Server runs the script (HOST-04) | 10 | ✅ finds, summaries, sort and `GetSummary`, value lists (pop-up menu, drop-down list, checkboxes, radio buttons, `ValueListItems`), Perform Script on Server ([scripts.md](protocol/scripts.md)) |
| NET-14 TLS | 2 | ✅ capture + public doc ([tls.md](protocol/tls.md)); `Notify` over TLS to check | ✅ TLS 1.2/1.3 and clear on one port, chosen by the first octet | 1 | ✅ trusted certificate and host name: green padlock, login, edit, commit |
| NET-15 HTTPS tunnel | 3 | ⬜ | ⬜ | — | ⬜ |
| NET-16 Persistent client cache | 3 | ⬜ | ⬜ | — | ⬜ |
| **NET-17 Reference session (first goal)** | 1 | ✅ commands.md §2 | ✅ | 1 | ✅ |

## Hosting

| Milestone | Prio | Documented | Code | Tests | FileMaker Pro |
|---|---|---|---|---|---|
| HOST-01 File lifecycle (open, close, folders) | 1 | ✅ capture + public doc | 🚧 `--databases`: files open at start, closed files not listed, paused files refuse commits; no admin commands yet | 1 | ⬜ |
| HOST-02 Backups | 3 | ✅ public doc + a running FileMaker Server's log ([backups.md](admin/backups.md)); a backup run's folder not observed | ✅ copy under the store lock while files stay open, `<name>_<date>_<time>` folders (`_InProgress` while running), keep N, hard links for unchanged files, container folders, verify (reopen + BaseCraft's consistency check), clone; `backup` command line, on-demand backup from the server console. Not yet: progressive backups, cancel | 4 | ⬜ |
| HOST-03 Schedules | 3 | ✅ public doc ([backups.md](admin/backups.md) §1.3) | ✅ JSON schedule file (`--schedules`, read again when it changes): backup and script schedules, daily, weekly, every N minutes between two times, enable/disable, run now; script schedules run as an account with HOST-04's engine, time limit with abort (changes dropped); runs logged in the `Event.log` layout. Not yet: once-only, verify, system-script and message schedules | 3 | ⬜ |
| HOST-04 Server-side script engine | 2 | ✅ capture + public doc: Perform Script on Server `0x1E` with and without wait, parameter, result, last error, record messages and end-of-script message ([scripts.md](protocol/scripts.md)); schedules (HOST-03) and Data API runs separate | ✅ Perform Script on Server: the script runs in its own session with BaseCraft's script engine, logged in as the caller; steps not supported on FileMaker Server return 3; changed records saved and announced to every session; wait and no wait. Not yet: the file's start layout, the index message `0x205`, nested Perform Script on Server | 2 | ✅ result, parameter, error codes, unsupported steps, new and edited records shown, wait and no wait, a four-second script: same values as on FileMaker Server |
| HOST-05 Server plug-ins | 4 | ⬜ | ⬜ | — | ⬜ |

## Web APIs

| Milestone | Prio | Documented | Code | Tests | FileMaker Pro |
|---|---|---|---|---|---|
| API-01 Data API (`/fmi/data`) | 2 | ✅ public doc + capture ([data-api.md](protocol/data-api.md)); not yet compared call by call with FileMaker Server 26 | ✅ sessions (Basic login with `fmrest`, bearer tokens, 15-minute expiry), product info, databases, layouts, scripts, metadata, records, finds, create, edit with `modId`, duplicate, delete, globals, the three script slots, run script, container uploads and URLs; body limit `--max-body-mb`. Not yet: `portalData` writes, related `fieldData`, `dateformats` 1 and 2, folders | 4 | ✅ a record edited through the Data API shows at once in FileMaker Pro 26; an edit of a record FileMaker Pro has open gets 301 |
| API-02 OData v4 | 3 | ⬜ | ⬜ | — | ⬜ |
| API-03 Admin API v2 (`/fmi/admin/api/v2`) | 3 | ✅ public doc | ⬜ | — | ⬜ |

## Administration

| Milestone | Prio | Documented | Code | Tests | FileMaker Pro |
|---|---|---|---|---|---|
| ADM-01 Configuration model | 2 | 🟡 public doc | ⬜ | — | ⬜ |
| ADM-02 `fmsadmin` command line | 3 | ⬜ | ⬜ | — | ⬜ |
| ADM-03 Log formats | 3 | ✅ capture | ⬜ | — | ⬜ |
| ADM-04 File tools (FMDeveloperTool) | 3 | ✅ capture | ⬜ | — | ⬜ |
| ADM-05 Web admin console | 4 | ⬜ | ⬜ | — | ⬜ |

## Security

| Milestone | Prio | Documented | Code | Tests | FileMaker Pro |
|---|---|---|---|---|---|
| SEC-01 Network access privileges, IP filtering | 2 | ✅ public doc + FileMaker Pro 26 sessions ([security.md](admin/security.md)); FileMaker Server's message to a client disconnected for idleness not captured | ✅ `fmapp` on port 5003 and `fmrest` on the Data API; inactive account (210), password to change (211), [Guest] ("Sign in as Guest"); IP allow and deny lists (IPv4 and IPv6 ranges) at accept on port 5003 and the HTTPS port; file list filtered by privileges, `--list-all-files` (Data API database names too); `--max-clients` (812 at LOGIN); `--idle-minutes` for sets with "Disconnect user from server when idle". Not yet: lock-out, `DenyGuestAndAutoLogin` | 9 | ✅ refused address: "could not be opened (Not found)"; Hosts dialog lists only the account's files, all of them with `--list-all-files`; "the host's capacity has been exceeded"; guest sign-in; inactive and must-change accounts; idle session closed, then FileMaker Pro reconnects by itself |
| SEC-02 Server certificates and TLS | 2 | 🟡 public doc + capture ([tls.md](protocol/tls.md) §3) | 🚧 `--tls-cert`/`--tls-key` (PEM), `--tls-self-signed`; certificate requests, import and renewal to do | 1 | ✅ PEM certificate trusted by Windows |
| SEC-03 External accounts (LDAP/AD, OAuth) | 4 | ⬜ | ⬜ | — | ⬜ |
| SEC-04 Hosting encrypted files | 4 | ⬜ | ⬜ | — | ⬜ |
| SEC-05 Administrator accounts | 3 | ⬜ | ⬜ | — | ⬜ |

## Out of scope

- Licence keys: nothing here generates, validates or bypasses them.
- WebDirect: the [BaseCraft](https://github.com/ripleyXLR8/basecraft) web build is the planned equivalent.

## Log

| Date | Change |
|---|---|
| 2026-12-03 | Repository created. Started the protocol documentation and the network layer (NET-01, 02, 04, HOST-01). |
| 2026-12-03 | Network layer merged: GIOP/CDR codec, session server on port 5003, Connect/Disconnect/Tickle handshake, open-reply framing. 19 tests. |
| 2026-12-03 | Protocol documentation published in docs/protocol: the six operations of the interface, the command frame, about 45 command codes, locking and notifications. |
| 2026-12-03 | Live sessions between FileMaker Pro 26 and FileMaker Server 26 captured: per-command layouts (commands.md), authentication with test vectors (authentication.md). |
| 2026-12-03 | First goal reached: FileMaker Pro 26 lists the files hosted by basecraft-server, logs in, opens a file, browses records with a portal, edits and commits, creates and deletes a record. The saved file opens on FileMaker Server 26. |
| 2026-12-03 | Finds on the host: QUERY programs decoded from 87 captured programs (find.md); basecraft-server runs find, projection and join steps and answers 80 of them octet for octet like FileMaker Server. FileMaker Pro 26 finds text, number ranges, dates, wildcards and related fields on basecraft-server. |
| 2026-12-03 | Two FileMaker Pro clients on one file (NET-08, NET-10, NET-11, [notifications.md](protocol/notifications.md)): "record in use" names the other user (error 8003); the host calls `Notify` on each client's own connection after a commit, and the other client's window refreshes; a client that lost its TCP connection resumes with its connection id. Same messages as FileMaker Server, checked with two FileMaker Pro 26 clients on basecraft-server. |
| 2026-12-03 | Schema edits on a hosted file ([schema.md](protocol/schema.md)): FileMaker Pro 26 adds, renames, retypes and deletes fields, changes field options, adds a table and a relationship, edits a layout, creates and edits a script and a value list on basecraft-server; the file reopens in FileMaker Pro and on FileMaker Server 26. Fixed: the `0x0F` reply carried an extra error code, value uploads and `UPDATE_TABLE` were refused, the `QUERY` structure steps and `COMPARE_MOD_COUNTS` were not answered, and value downloads used a u32 length. |
| 2026-12-03 | TLS on port 5003 ([tls.md](protocol/tls.md), NET-14, SEC-02): the client opens with a TLS ClientHello and the host either answers it or closes; basecraft-server serves TLS 1.2/1.3 and clear on the same port, with a PEM certificate or a self-signed one made at start. FileMaker Pro 26 completes the handshake up to the certificate check, refuses a self-signed certificate and continues in clear with an orange padlock. |
| 2026-12-03 | Stored calculations on a hosted file (NET-06, [schema.md](protocol/schema.md) §4.1): after FileMaker Pro adds a stored calculation or changes its formula, basecraft-server computes it for every record with BaseCraft's formula engine and announces the records node, as FileMaker Server does; FileMaker Pro 26 shows the values at once, and the file reopens. Record edits carry their own calculation values from the client. The session replay now matches FileMaker Server's records, calculations included. |
| 2026-12-03 | Finds (NET-13, [find.md](protocol/find.md)): finds on unstored calculations (the host evaluates the formula for each record) and date patterns such as `*/11/*`. Replayed in session order, all 87 captured `QUERY` programs get FileMaker Server's reply octet for octet. FileMaker Pro 26 finds `Len = 5` on an unstored calculation and `*/11/*` on a date on basecraft-server. |
| 2026-12-03 | TLS checked with FileMaker Pro 26 ([tls.md](protocol/tls.md) §3.4, §4): with a certificate trusted by Windows and the host opened by name, the session stays in TLS 1.3 (green padlock), and login, edit and commit work. Opened by IP address, the same certificate is refused and the client falls back to clear. |
| 2026-12-03 | Large files and fast commits (NET-09): a commit writes only the leaves that change, the record-id set entries and the edited records' index keys, then replaces the file atomically; the full rewrite stays as the fallback. Tables past 32 000 records are written correctly (record-id set in pieces, record ids past 16 511 on three octets). On a 40 000-record file a commit takes about 0.17 s instead of 0.7 s (release). FileMaker Pro 26 shows the 40 000 records, edits the last one, creates and deletes a record on basecraft-server; the file then opens in FileMaker Pro. |
| 2026-12-03 | Tested with a real association file: joins with `≠`, `<`, `≤`, `>`, `≥` and `×` relationships (a type-ahead portal was empty, now shows the same rows as a local file); a connection id the host never issued gets `BAD_PARAM` as on FileMaker Server, so FileMaker Pro reconnects after a server restart instead of failing its logins with 212; `fmapp` shared with all users. |
| 2026-12-03 | Second pass with the association file: a `Tickle` whose string padding is zero (not `CFM`) was refused, and FileMaker Pro then lost the file; a projection from a record-id set sent by the client returned nothing (a portal two relationships away was empty); a value-list step (`13`), not answered yet, made FileMaker Pro loop at full CPU and is now refused. Finds on text, numbers, dates, `*`, `=`, `==`, `!`, `...`, quotes and patterns found the same counts as a local copy. |
| 2026-12-04 | Summaries, sort and Perform Script on Server (NET-13, [find.md](protocol/find.md) §6–7, [commands.md](protocol/commands.md)): captured on a 3 000-record table, a sort is done by the client after one `DOWNLOAD_LIST` of the found set, and so are sub-summaries, running totals and `GetSummary` on a sorted set; while the found set is unsorted the client asks the host for each summary field with a `QUERY` summary step. basecraft-server answers total, count, average, minimum, maximum, standard deviation, fraction of total and running totals over all records or a found set, digit for digit like FileMaker Server (35 more captured programs replayed, 122 in all). Perform Script on Server (`0x1E`) gets error 3: FileMaker Pro 26's script carries on with `Get ( LastError )` = 3. Checked with FileMaker Pro 26 on basecraft-server: the same summary values as on FileMaker Server, sort and `GetSummary` by region. |
| 2026-12-04 | Value lists (NET-13, [find.md](protocol/find.md) §8, [commands.md](protocol/commands.md)): captured on lists fed by one field, two fields, the second only, sorted by the second, related values only, numbers, dates, multi-line text and 4 000 values, shown as pop-up menus, drop-down lists, checkboxes and radio buttons and read by `ValueListItems`. The client asks the host with a `QUERY` value-list step (opcode `13`): one row per index key with its first record's texts, long lists in 1000-octet parts. Related values come from a join step and custom values from the schema, both without the host's help. basecraft-server answers the 22 programs of the session octet for octet like FileMaker Server (144 in all); FileMaker Pro 26 shows the same lists on basecraft-server as on FileMaker Server. |
| 2026-12-04 | Containers (NET-12, [containers.md](protocol/containers.md)): captured inserting, exporting and replacing pictures, PDF and other files from 1 KB to 12 MB. Files above about 1 MB go to the host's HTTPS port first (`GET /fmws` file list, upload folders, `PUT` of the file, keyed by the connection and session ids), then a short `UPLOAD_BINARY` names the upload; reading back uses `DOWNLOAD_WITH_LOCK` pieces of about 1 MB on port 5003. basecraft-server now serves that HTTPS port, reads the `UPLOAD_BINARY` stack as captured (16 octets on top, not 14), counts a container field's change in a commit, and sends long downloads in pieces FileMaker Pro accepts. Checked with FileMaker Pro 26 on basecraft-server: a picture shows, five files export byte-identical (up to 12 MB), replace and record delete persist after closing and reopening. Also: a request for a live session on an extra TCP connection is now served with that session ([find.md](protocol/find.md) §8). |
| 2026-12-04 | Data API (API-01, [data-api.md](protocol/data-api.md)): `/fmi/data/v1`, `v2` and `vLatest` on the HTTPS port, from the public Claris documentation and recorded replies of FileMaker Server 26. Log in with an account whose set has `fmrest`, then layouts, scripts, metadata, records, finds, edits with `modId`, scripts before and after a request, globals and containers. Each call loads the file as its account and saves through the Perform Script on Server path: a record a FileMaker Pro client has open gets 301, and saved changes are announced to the FileMaker Pro clients. Checked with FileMaker Pro 26: an edit through the Data API shows at once in its window. BaseCraft's own Data API client (File › Open Remote) works against basecraft-server. |
| 2026-12-04 | Perform Script on Server (HOST-04, [scripts.md](protocol/scripts.md)): captured with and without "Wait for completion", with a parameter, an `Exit Script` result, a failing find, steps FileMaker Server does not run, record changes and a four-second script. The host runs the script in a session of its own with BaseCraft's script engine (pinned to its current main), saves the records it changed and announces them; the caller gets the result and the server error in the reply, the changes and an end-of-script message `0x2000` in the back channel, or as a `Notify` when it does not wait. Checked with FileMaker Pro 26: the same `Get ( ScriptResult )`, `Get ( LastError )`, records and timings as on FileMaker Server. |
| 2026-12-04 | Containers, leftovers (NET-12, [containers.md](protocol/containers.md) §2, §5, §6): captured clearing a container field (Set Field with `""`, the Delete key), replacing and deleting records on open, secure and embedded storage, and FileMaker Server's container folder between the steps. The client keeps the use counts (a replace sends +1 then −1, and one more −1 at the commit; a record delete one −1 per value); at 0 FileMaker Server deletes the item and its external file. basecraft-server now does the same, names a second file of the same name `<name>_1`, keeps HTTPS uploads under the `X-FMS-Rename` name, and removes uploads a session never named when it ends and at start (FileMaker Server: at start). Checked with FileMaker Pro 26 on basecraft-server: Set Field and Delete key clears, replace and record delete removed the open and secure files; a 5.9 MB and a 3.2 MB insert went through the HTTPS port. |
| 2026-12-04 | Backups and schedules (HOST-02, HOST-03, [admin/backups.md](admin/backups.md)), from the public Claris documentation and a running FileMaker Server's event log: a backup copies each hosted file while holding its store lock, so files stay open and no commit is half in the copy, into `<schedule>_<YYYY-MM-DD>_<HHMM>` folders of the backup folder (`_InProgress` while running), with the container folders, hard links for unchanged files, keep N, verify (reopened and checked with BaseCraft's consistency check) and clone. `basecraft-server backup` backs up a folder offline; `--backups` and the console's `backup` make an on-demand one. A JSON schedule file runs backups and scripts daily, weekly or every N minutes; a script schedule runs as an account with the server's script engine and announces its changes to the clients. Writes and deletes stay inside the backup folder. Progressive backups documented, not implemented. |
| 2026-12-04 | Server scripts and the Data API on large files (HOST-04, API-01, [scripts.md](protocol/scripts.md) §5, [data-api.md](protocol/data-api.md) §8): the hosted file is loaded once into a database shared by server scripts and Data API calls, kept in step with every commit (records committed by FileMaker Pro clients are read again one by one), and their changes are written like a client's commit, in place. The file is no longer held while a script runs: a FileMaker Pro read during a 6-second server script waited 5 ms instead of the whole script. On a 50 000-record file (release): Data API GET record 600 → 28 ms, `_find` 780 → 190 ms, PATCH 1.2 s → 0.55 s, a server script editing one record 1.16 → 0.53 s; most of what is left is the store reading its entries again after each save, as for a client's commit (`tests/perf.rs`). A record a client committed during the run, or whose id a client was given, gets 301, and so do new records of a table whose serial number a client took during the run. |
| 2026-12-04 | Network access (SEC-01, [admin/security.md](admin/security.md)), from the public Claris documentation and FileMaker Pro 26 sessions: IP allow and deny lists (`--allow-ip`, `--deny-ip`, IPv4 and IPv6 ranges) close refused connections at once on port 5003 and the HTTPS port, and FileMaker Pro 26 reports the file as not found; the Hosts dialog lists only the files the account can open, or all of them with `--list-all-files` (the Data API's database names follow); `--max-clients` refuses further logins with 812 ("the host's capacity has been exceeded"); `--idle-minutes` closes idle sessions of privilege sets with "Disconnect user from server when idle". [Guest] sign-in works over the network (the client sends the guest's stored name); inactive accounts get 210 and must-change ones 211. Fixed: the values of `[2]` are served before a login, so FileMaker Pro resumes a session after a lost connection instead of quitting. |
