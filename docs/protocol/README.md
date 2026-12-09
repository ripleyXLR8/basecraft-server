# FileMaker hosting protocol (port 5003): overview

These pages describe the protocol that FileMaker Pro 26 uses to work with a file hosted by FileMaker Server 26. The goal is to let `basecraft-server` interoperate with unmodified FileMaker Pro clients.

| Page | Content |
|---|---|
| [interfaces.md](interfaces.md) | the remote interface, the marshalling of each operation, the command frame inside `Perform`, the opcode table |
| [architecture.md](architecture.md) | server processes and ports, what data travels, sessions, locking, notifications |
| [commands.md](commands.md) | per-opcode argument stacks and replies seen in a live session, and the order of commands for open → edit → commit |
| [data-api.md](data-api.md) | the FileMaker Data API on the HTTPS port: URLs, sessions, records, finds, scripts, containers, errors |
| [odata.md](odata.md) | the FileMaker OData v4 API on the HTTPS port: credentials, entity sets, query options, `$filter`, scripts, `$batch`, errors |
| [scripts.md](scripts.md) | Perform Script on Server: request, reply, back-channel messages, what the client gets |
| [notifications.md](notifications.md) | two clients: record in use, change notifications, resumption after a lost connection |
| [schema.md](schema.md) | schema edits: uploads, `UPDATE_TABLE`, structure steps of `QUERY`, cache checks, what the host changes itself |
| [tls.md](tls.md) | TLS on port 5003: when it starts, what the client offers, certificates, fallback to clear |
| [https-tunnel.md](https-tunnel.md) | the HTTPS tunnel: switching it on, the WebSocket upgrade on port 443, framing of GIOP messages |
| [client-cache.md](client-cache.md) | the persistent client cache: cold and warm opens, `COMPARE_MOD_COUNTS` for structure and records, file identity |
| [authentication.md](authentication.md) | how account names and passwords are protected on the wire, recovered by the host and checked against the file, with test vectors |
| this page | the layers and the session sequence, step by step |

Tags used everywhere:
- **(confirmed)**: the fact is certain.
- **(to verify)**: an inference that still needs a live capture.

Prior capture-based specs NET-01 (transport), NET-02 (handshake), NET-04 (authentication) and HOST-01 (file lifecycle) remain the reference for byte-level test vectors. These pages extend and in places correct them.

## 1. The protocol in one paragraph

The transport is **plain CORBA**: GIOP 1.2 over TCP port 5003, CDR-encoded, optionally inside TLS.
- The host exposes **one object**, repository id `IDL:RCFMP12:1.0`, at a fixed 23-octet object key.
- The client exposes the same interface on its own port 5003, for call-backs.
- Only six operations exist: `Connect`, `Tickle`, `Disconnect`, `Perform`, `Notify` and `Reconnect`.
- Almost all of the work goes through `Perform`. It carries an opaque octet sequence: a 20-octet big-endian header (opcode, task, transaction, session, file, idle time) followed by a **last-in-first-out argument stack**.
- The opcodes are commands of the shared database engine: open a file, log in, download or upload entries of the file's internal B-tree, lock, commit, find, and so on.
- Each `Perform` reply also returns a small **back channel** block, which the host uses to push pending messages.
- Change notifications are `Notify` calls that the host makes on the client's own TCP connection, used in both directions ([notifications.md](notifications.md)).

(confirmed)

## 2. Session sequence

Each step lists the operations involved, then what is known about the payload.

### 2.1 Connect and handshake

1. **TCP and TLS.** The client first tries TLS on 5003. If the host is not configured for TLS, the host closes the connection and the client reconnects in clear (NET-01 B-18, [tls.md](tls.md)). (confirmed)
2. **Interface check.**
   - `_is_a("IDL:RCFMP12:1.0")`: the host must answer TRUE. (confirmed)
   - The host must also answer `LocateRequest` for the key with OBJECT_HERE. (confirmed)
3. **`Connect`**, with these arguments:
   - the client's callback object reference (an IOR listing all of its addresses, port 5003);
   - two empty strings;
   - the client identification block (NET-02 B-2b).
   The reply carries:
   - the 32-bit **connection id**;
   - the server identification block;
   - an empty string.
   (confirmed)
4. **First `Connect` undone.** Without TLS, the client immediately sends `Disconnect(id)`, warns the user that the link is unencrypted, then sends a second, identical `Connect` on the same TCP connection. The host must accept this. (confirmed)
5. **Calls from the host.**
   - The client's first request carries the `BI_DIR_IIOP` service context: the host may send its own requests back on the same TCP connection. (confirmed)
   - With two clients on FileMaker Server 26, the host called each client this way (`LocateRequest`, then `Notify`) and never opened a TCP connection of its own, even though the IOR lists the client's addresses. (confirmed, [notifications.md](notifications.md) §2.2)
   - An earlier capture spec (NET-01 B-24) describes the host opening a separate connection; this was not seen with FileMaker Server 26. (to verify)

### 2.2 Authentication

All of these are `Perform` commands. Each one is answered with a FileMaker error code.

**Listing the host's files** uses `GET_FILE_LIST` (opcode `0x4D`).
- The client makes automatic attempts first: no credentials, then the operating-system user name.
- It then asks the user and retries with the typed account (NET-04 B-2).
- The reply lists only the files that account may open.
- (confirmed)

**Opening a file** uses `OPEN_FILE` (`0x4E`), then `LOGIN` (`0x50`).
- `OPEN_FILE` carries the file name. The host answers with a file id and with which kinds of accounts the file supports: guest, OAuth, and so on. (confirmed)
- `LOGIN` is tried automatically with `Admin` and an empty password, then with the operating-system user name, and only then with typed credentials (NET-04 B-2). (confirmed)

**How the host checks an account.**
- It searches the file's own account catalogue.
- It checks the password verifier.
- It checks the privilege set for `[fmapp]`.
- It applies the lock-out after repeated failures.
- (confirmed)

**Answers.**
- 0 means OK.
- 211 means the password has expired. The client then sends `LOGIN` again with the new password.
- 212 means an invalid account or password.
- (confirmed)

**On the wire.** The credentials are XOR-ed with a keystream derived from a per-connection salt (sent in clear in the `Connect` reply) and a per-command key. [authentication.md](authentication.md) gives the scheme, the host-side check against the file's stored verifiers, and test vectors. (confirmed)

### 2.3 Open the database and fetch its structure

After a successful login, the client reads the file's structure **from the file's internal tree**:
- tables and fields;
- relationships;
- layouts;
- value lists;
- scripts;
- privilege data;
- and so on.

It uses the download commands: `DOWNLOAD_FROM_HOST` `0x0F`, `DOWNLOAD_LIST` `0x5C` and `DOWNLOAD_FILE` `0x5F`. Each one names a key or a key range. The reply holds the matching entries (key and value). (confirmed)

- There is no separate "get layout" or "get script" command. A layout is just a sub-tree of the file. (confirmed)
- Large replies may exceed one GIOP message. The host then splits them into GIOP fragments (NET-01 B-22). (confirmed)
- The command's `reply_capacity` argument bounds each reply. It ranges from 20 octets to 2 MiB. (confirmed)
- Small helpers called around the open: `HOST_TIMESTAMP` `0x52`, `GET_FILE_SIZE` `0x53`, `GUEST_COUNT` `0x54`, `CHANGE_SESSION_NAME` `0x66`. (to verify: exact order)

### 2.4 Read, find and sort records

- **Read.** Record data is fetched like any other entries: by key or key range, with `0x0F`/`0x5C`. It is cached by the client. (confirmed)
- **Cache refresh.** The client re-validates cached entries with `COMPARE_MOD_COUNTS` `0x59`. (confirmed)
- **Find.**
  - The client sends a compiled query program with `QUERY` `0x56`.
  - The host runs it against its indexes and returns the matching record ids.
  - `CANCEL_QUERY` `0x9B` aborts the query.
  - (confirmed)
  - The host builds any index the query needs, or the client asks for one with `BUILD_INDEX` `0x55`. (confirmed)
- **Sort.** There is no sort command. Sorting happens on the client, over downloaded data: a sort sent no command beyond one download. (confirmed)

### 2.5 Create, edit and commit records

1. **Edit an existing record.**
   - The client takes a **write lock** on the record's key path, with `LOCK` `0x3C` or `DOWNLOAD_WITH_LOCK` `0x5A`.
   - If another session holds the lock, the reply is error 8003 with the holder's name, and FileMaker Pro shows "record in use" with that name ([notifications.md](notifications.md) §1). (confirmed)
   - Nothing is sent to the holder. (confirmed)
2. **New record.** `CREATE_RECORD` `0x47` returns a new record id. Auto-enter serial numbers come from `NEXT_SERIAL` `0x48`. (confirmed)
3. **Changes.** The changed entries are uploaded with `UPLOAD_TO_HOST` `0x0D` or `UPLOAD_WITH_LOCK` `0x5B`. (confirmed)
4. **Commit.**
   - `COMMIT_RECORDS` `0x46` makes the changes durable.
   - `UNLOCK` `0x3E` or `KILL_ALL_LOCKS` `0x41` release the locks.
   - (confirmed)
   - Observed order for an edit: `LOCK` at the first keystroke; on commit `UPLOAD_LIST_TO_TEMP` `0x0E`, `COMMIT_RECORDS` `0x46`, `TRANSACTION_INFO` `0x67`. No `UNLOCK` follows: the commit releases the record lock. (confirmed, see commands.md §2)

### 2.6 Change notifications to other clients

- Each client subscribes once per file with `REQUEST_NOTIFICATION` `0x3F`. (confirmed)
- When another session commits, the host calls `Notify` on each subscribed client's own TCP connection, within a second; the data lists the changed records or structure items. The client re-reads what it shows, or only updates its record count. (confirmed, [notifications.md](notifications.md) §2–3)
- Other host→client messages can be piggy-backed on `Perform`/`Tickle` replies, in the back-channel block (interfaces.md §3.4). None were seen. (to verify)

### 2.7 Idle, close and disconnect

- **Idle.** After 60 s without traffic the client sends `Tickle`. The host answers with a back-channel block, for example `FE 00`. (confirmed)
- **Closing a file.** `LOGOUT` `0x51` closes the file for this session. (to verify: when it is sent. When the user closed the last window, the client sent one `UNLOCK` and then reset the TCP connection, with no `LOGOUT` and no `Disconnect`. (confirmed)) On quit, the client sends two final `Perform` calls (NET-01 B-25), then resets the TCP connection without a GIOP CloseConnection. The host must treat the reset as a normal end. (confirmed)
- **Disconnect.** `Disconnect(id)` drops a connection id and keeps the TCP connection. (confirmed)
- **Transport time-out.** The host closes a connection that has been idle for at least about 140 s (NET-01 B-17). (confirmed)

## 3. Minimum a BaseCraft host must implement

To let FileMaker Pro open a hosted file and edit one record:

**Transport.**
- GIOP 1.2 framing, both byte orders in, little-endian out.
- Reassembly of fragmented requests.
- `LocateRequest`.
- `_is_a`.
- `OBJECT_NOT_EXIST` for unknown keys.

**Interface.** `Connect`, `Disconnect`, `Tickle`, `Perform`; `Notify` as a call from the host. A request quoting a known connection id on a new TCP connection resumes that connection ([notifications.md](notifications.md) §5).

**Back channel.** Always `FE 00` until notifications are implemented.

**Commands**, all (to verify) by capture as the exact set used:
- `0x4D` GET_FILE_LIST (Hosts dialog);
- `0x4E` OPEN_FILE;
- `0x50` LOGIN;
- `0x51` LOGOUT;
- `0x52` HOST_TIMESTAMP;
- `0x53` GET_FILE_SIZE;
- `0x66` CHANGE_SESSION_NAME;
- `0x0F` DOWNLOAD_FROM_HOST;
- `0x5C` DOWNLOAD_LIST;
- `0x59` COMPARE_MOD_COUNTS;
- `0x3C` LOCK, `0x3E` UNLOCK, `0x41` KILL_ALL_LOCKS, `0x42` LOCK_FINISHED;
- `0x3F` REQUEST_NOTIFICATION (may succeed without ever notifying);
- `0x5A` DOWNLOAD_WITH_LOCK, `0x5B` UPLOAD_WITH_LOCK, `0x0D` UPLOAD_TO_HOST;
- `0x47` CREATE_RECORD, `0x48` NEXT_SERIAL;
- `0x46` COMMIT_RECORDS.

**Store.** A key/value view of the `.fmp12` file, with the engine's own key encoding, that can be read by key range and written transactionally.

**Optional for a first milestone:**
- change notifications (`Notify` on the client's connection, [notifications.md](notifications.md));
- finds on the host (`0x56`);
- containers (`0x58`, `0x60`–`0x63`);
- scripts on the server (`0x1E`, [scripts.md](scripts.md));
- TLS ([tls.md](tls.md)).

## 4. Open questions

Answered by the live session of December 2026 (details in commands.md and authentication.md):
1. **Opcodes of an open + edit session, and their stacks.** Answered: commands.md §2 and §3. Several stacks are still only partly interpreted; each field carries its own tag.
2. **Status layout in replies.** Answered: the reply is the host buffer from offset 0, with no separate header. For most commands the top of the stack is a u16 FileMaker error code. (confirmed)
3. **Key encoding.** Answered: per path component, a u8 length and the path integer, then a u8 total length on top. The paths are the ones BaseCraft's reader already uses. (confirmed)
4. **Callback.** Answered: the client works without it. The host did not open it from behind NAT. (confirmed)
5. **Unfragmented large replies.** FileMaker Pro 26 accepted container replies of about 1 MB in one message ([containers.md](containers.md)). basecraft-server sends replies whole by default; `--giop-fragment N` splits longer ones as FileMaker Server does (a Reply with flags `03`, then Fragments carrying the request_id). FileMaker Pro 26 opened, browsed, edited and committed with `--giop-fragment 1024`.
6. **Back-channel message codes.** Answered for notifications: codes `0x101`, `0x201`, `0x401`, `2`, `3` inside `Notify` ([notifications.md](notifications.md) §3). `Perform` and `Tickle` replies never carried messages; their codes (alerts, file closing) are still open.
7. **`Notify` and `Reconnect`.** `Notify` answered: the host calls it on the client's own connection (notifications.md §2.2). `Reconnect` still open: after a lost TCP connection the client resumed by quoting its connection id on a new connection, without `Reconnect` (§5).
8. **Opcodes of PERFORM_SCRIPT_ON_HOST and SEND_PASSCODE_EMAIL.** Perform Script on Server answered: `0x1E` ([scripts.md](scripts.md)). SEND_PASSCODE_EMAIL still open.
9. **Lock refusal ("record in use").** Answered: error 8003 with the holder's `user (account)` (notifications.md §1).

New open questions:

10. The field of the file's block 2 that holds the LOGIN `file_value` (authentication.md §3.2).
11. The meaning of the `OPEN_FILE` reply's u64 and flags, and of the extra LOGIN reply octets.
12. The entry encoding inside download replies, compared with the leaf records BaseCraft reads.
13. The encoding of `QUERY` programs: answered for finds, portals and related finds in [find.md](find.md); date patterns with free components (finder kind 9) and the other step opcodes are still open. The `DOWNLOAD_LIST` id lists are record-id set items (commands.md §5).
