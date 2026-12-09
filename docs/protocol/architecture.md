# FileMaker Server 26: architecture relevant to a compatible host

This page describes, in our own words, how a FileMaker 26 host is organised, as far as a re-implementation needs to know. Tags as in [interfaces.md](interfaces.md): **(confirmed)** or **(to verify)**.

## 1. Processes and ports

| Process | Role | Port(s) | Needed by BaseCraft? |
|---|---|---|---|
| `fmshelper` | supervisor: starts, watches and stops the other processes; internal admin gateway | 5013 | no (systemd or our own supervisor) |
| `fmserverd` | **database server**: hosts the files and speaks the hosting protocol to FileMaker Pro/Go | **5003** (clients), 50003 (local, internal components), 1895 (local HTTP: container streaming, OAuth) | **yes: this is what `basecraft-server` replaces** |
| `fmsased` | script engine: schedules and "Perform Script on Server" | ephemeral | later |
| `fmwipd` | web publishing engine (Data API, WebDirect) | 8989 local | no |
| `fmsib` | progressive backup | 50004 | no |
| `fmscwpc`, `fmxdbc_listener`, `fmodata` | custom web publishing, ODBC/JDBC, OData | 2399, 3001 | no |

These facts are (confirmed). Port use comes from ROADMAP-SRV §1.3.

- All the server processes share one database engine. That engine is the same one FileMaker Pro uses. (confirmed)
- The script engine and the web engine connect to the database server as **clients of the same hosting protocol**. A correct port-5003 implementation therefore also serves them. (to verify)
- The processes coordinate over a second, internal CORBA protocol. Its repository ids start with `IDL:FMS/` and `IDL:FMSTypes/`: event hub, event links, components, start/stop and progress reports, backup events. (confirmed)
- FileMaker Pro clients never use the `IDL:FMS/` interfaces. BaseCraft does not need them. (confirmed)

## 2. Layers of the hosting protocol

```
TCP 5003 (optionally TLS, NET-14)
 └─ GIOP 1.2 / CDR                         standard OMG
     └─ one object, IDL:RCFMP12:1.0         Connect / Tickle / Disconnect / Perform / Notify / Reconnect
         └─ Perform octet sequence          20-octet header + LIFO argument stack (big-endian)
             └─ engine command (opcode)     open, login, download/upload tree entries, lock, commit, query ...
         └─ back-channel octet sequence     pending host→client messages piggy-backed on replies
 + host → client calls (Notify) on the same TCP connection, GIOP used in both directions
```

(confirmed)

## 3. What travels: tree entries, not pages, not "records as rows"

A `.fmp12` file is internally a hierarchical B-tree store. Every item lives under a hierarchical key: schema, layouts, scripts, table data, indexes, and so on.

The hosting protocol exposes that store **at the level of keys and entries**.

**Reads.**
- The client asks for the entries under a key, or between two keys, with the download commands (`0x0F`, `0x5C`, `0x5A`).
- The host packs the matching slots (key + value) into the reply.
- The host reads them from its page cache, but it does not send raw 4 KiB file blocks.
- (confirmed)

**Writes.**
- The client sends back modified entries with the upload commands (`0x0D`, `0x5B`).
- It then commits with `0x46`.
- New records get their id from `0x47`, and serial values come from `0x48`.
- (confirmed)

**Client cache.**
- The client keeps a cache of downloaded entries.
- It checks them for staleness with `0x59` (modification counters). (confirmed)
- It refreshes them when it receives notifications. (to verify)

**Who computes what.**
- FileMaker Pro itself interprets everything above the store: layouts, calculations, sorting, rendering. (to verify for sort)
- The host runs some work itself:
  - finds (`0x56`, a compiled query program executed on the host, which returns the matching record ids);
  - index builds (`0x55`);
  - scripts on the server;
  - container streaming.
- (confirmed)

**Consequence for BaseCraft.** `basecraft-server` must serve the **internal key/value structure of the .fmp12 file**, in the engine's own key encoding. The BaseCraft file-format work (the reader and writer of `.fmp12`) is therefore the foundation of the server. A server cannot translate to a relational model on the fly. (confirmed)

## 4. Sessions, files and users

- **Connection.** A connection is one `Connect` id plus one callback reference. It can hold several sessions and several open files. (confirmed)
- **Session id and file id.** These two header fields route each command. The host returns the file id when it opens the file (`0x4E`). (confirmed)
- **Account checks.** Login checks happen per file. The account catalogue and the privilege sets are stored inside the hosted file. (confirmed)
- **Host-wide checks.**
  - The file-list filter: each user only sees the files they can open.
  - "Block new users".
  - The `[fmapp]` extended privilege.
  - These are (confirmed).
- **Idle handling.**
  - The client sends `Tickle` every 60 s.
  - The host has its own 125 s keep-alive.
  - The transport closes idle connections after about 140 s (NET-01 B-17).
  - (confirmed)

## 5. Locking and transactions

Locking follows the classic **multi-granularity** model, applied to key paths of the store. (confirmed)

| Mode | Meaning |
|---|---|
| none | no lock |
| intent-notify, intent-read, intent-write, intent-exclusive | placed on ancestors of the item really locked |
| notify | no access right; only asks to be told about changes (used for "watch this record/table") |
| read | shared read |
| read + intent-write, read + intent-exclusive | combined modes |
| write | the record is being edited ("record in use" for others) |
| exclusive | exclusive access (schema changes, ...) |
| reject variants | a request that failed immediately instead of waiting |

The table and its semantics are (confirmed). The compatibility matrix is assumed to be the textbook one. (to verify)

basecraft-server's lock check: type 9 (write) and 10 (exclusive) are captured, and they are the only types FileMaker Pro 26 sent in every captured session (records, finds, schema edits, containers, scripts: `LOCK` always 9, `LOCK_UPGRADE` always 9 to 10), so the others cannot be checked with FileMaker Pro; the other numbers are taken in the order of the table above (1–4 intent notify, read, write, exclusive; 5 notify; 6 read; 7–8 read with intent write or exclusive; 11–12 the reject variants). A lock on a key puts the matching intent lock on each of its ancestors: read and intent read give intent read, the others intent write; none, notify and intent notify give nothing. A request is refused (8003, naming the holder) when another session holds an incompatible lock on the key itself, on an ancestor (checked against the request's intent), or below the key (its intent checked against the request). So record locks under one table never block each other, but locking a table's records node `[T].[5]` (as Manage Database does around a stored calculation, [schema.md](schema.md) §4.1) waits until no other session edits a record of that table, and the other way round.

Lock request outcomes: waiting, granted, notify-only, time-out, rejected, cancelled. (confirmed)

**Lock commands.**
- `0x3C` LOCK, `0x3D` LOCK_UPGRADE, `0x3E` UNLOCK, `0x41` KILL_ALL_LOCKS, `0x42` LOCK_FINISHED.
- `0x5A` and `0x5B` combine a read or a write with a lock.
- A refused lock comes back as error 8003 with the holder's `user (account)`; FileMaker Pro shows its "record in use" alert naming that user. (confirmed, [notifications.md](notifications.md) §1)

**Conflicts.** The holder is not told when another session is refused: no host→client call was seen. A `NOTIFY_CONFLICT` (`0xBD`) frame exists in the opcode table; when it is used is (to verify).

**Change notification.**
- Each client subscribes to a file once with `0x3F`. When another session commits, the host calls `Notify` on the client's own TCP connection with one message per changed record or structure item. (confirmed)
- The host coalesces notifications for about 250 ms; they arrived 0.08 to 0.9 s after the commit. (confirmed)
- On receipt FileMaker Pro re-downloads the records it shows and updates its found set, or only its record count for created and deleted records. (confirmed)

**Transactions.** Record changes are staged by the client and committed atomically by `0x46`. `0x67` queries transaction state. (confirmed)
- The host keeps the uncommitted state per session. It discards that state when the session ends or is killed. (to verify)

## 6. File lifecycle on the host

Administrative states are open, paused and closed. The actions and events are in HOST-01. (confirmed)

- On close, the host asks connected clients to close the file. This goes through back-channel or callback messages (§3.4 of the interface page). (to verify)
- On pause, clients can still read but cannot commit. (to verify: probably lock refusals)
- basecraft-server with FileMaker Pro 26 (checked): while a file is paused, the first keystroke in a field gets "The file is locked or in use" (the record lock is refused); after resume, edits commit again. A file closed from the console while a client has it open drops that client's session: FileMaker Pro 26 shows "Reconnecting…" with "Close file" at its next action, and if the file is opened again meanwhile it reconnects, logs in again and carries on. A file copied into the database folder is listed closed; FileMaker Pro reports it "not found" until the console opens it, then opens it. FileMaker Server's own close message to clients was not captured.

## 7. Container data

- Container fields are not sent through `Perform` once they pass a threshold.
  - The host gives a streaming URL (`0x62`).
  - The client fetches the data over the host's HTTP(S) port. On the reference server this goes through nginx to local port 1895, paths `/Streaming/...` and `/Streaming_SSL/...`.
  - (confirmed for the URL path; to verify for the threshold)
- Uploads use `0x58`.
