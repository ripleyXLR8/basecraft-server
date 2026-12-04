# FileMaker hosting protocol: interface catalogue

This page lists every remote interface a FileMaker Pro 26 client uses against a FileMaker host on TCP port 5003, with the exact marshalling of each operation, and then the inner command layer carried inside `Perform`.

Tags:
- **(confirmed)**: the fact is certain.
- **(to verify)**: the fact is an inference that still needs a live capture.

Everything that is plain GIOP 1.2 or CDR follows the OMG CORBA 3.3 specification, Part 2, chapter 9 (<https://www.omg.org/spec/CORBA/3.3/Interoperability/PDF>). This page only adds what is specific to FileMaker.

## 1. CORBA layer

### 1.1 Object and interface

| Item | Value | Tag |
|---|---|---|
| Repository ID | `IDL:RCFMP12:1.0` | (confirmed) |
| Object key (23 octets) | `ff 6f 6d 6e 69 49 4e 53 50 4f 41 ff 46 4d 50 4f 41 00 46 4d 52 50 4f` | (confirmed) |
| Objects per host | one well-known object. Every client request targets this key. | (confirmed) |
| Objects per client | the client also serves one object of the same interface, on its own port 5003, with the same key. Its reference is sent in `Connect`. | (confirmed) |
| User exceptions | none. Errors are reported inside the octet sequences (§2.5) or as standard system exceptions. | (confirmed) |
| Byte order | the client sends little-endian. The server must accept both orders and may always reply little-endian. | (confirmed) |

The client checks the interface with the standard `_is_a("IDL:RCFMP12:1.0")`, and the server must answer TRUE. The host also answers `LocateRequest` for this key with OBJECT_HERE. (confirmed)

### 1.2 Equivalent IDL

This IDL is written for this document. It is equivalent on the wire to what the client expects. Parameter names are descriptive only, since names never travel.

```idl
typedef sequence<octet> OctetSeq;

interface RCFMP12 {
  unsigned long Connect(in RCFMP12 callback, in string unused1, in string unused2,
                        inout OctetSeq identity, out string unused3);
  void          Tickle(in unsigned long connection, in string unused, inout OctetSeq data);
  void          Disconnect(in unsigned long connection, in string unused);
  void          Perform(in unsigned long connection, in string unused,
                        in unsigned long reply_capacity,
                        inout OctetSeq command, out OctetSeq back_channel);
  void          Notify(in unsigned long connection, in string unused,
                       in OctetSeq data, out OctetSeq back_channel);
  boolean       Reconnect(in unsigned long connection, in RCFMP12 callback, in string unused);
};
```

- The signatures above are (confirmed).
- In every observed message the `string` arguments are empty: a CDR length of 1 followed by the NUL octet. (confirmed)
- Earlier capture notes read some bytes in a way this catalogue corrects:
  - the four ulongs `1, 0, 1, 0` in `Connect` are really the two empty strings;
  - the `00 43 46 4d` ("\0CFM") seen in `Tickle` and `Perform` is the NUL of the empty string, followed by three **padding** octets. Those octets happen to be non-zero, and a receiver must ignore them. (confirmed)

### 1.3 Marshalling order (request body, then reply body)

All alignment is relative to the start of the GIOP message (GIOP 1.2: the request body is 8-aligned).

| Operation | Request body | Reply body (status NO_EXCEPTION) | Tag |
|---|---|---|---|
| `Connect` | IOR `callback` · string · string · seq<octet> `identity` | ulong result = connection id · seq<octet> `identity` (now the server's block) · string (empty) | (confirmed) |
| `Tickle` | ulong connection · string · seq<octet> `data` | seq<octet> `data` (the server's back-channel block, §3.4) | (confirmed) |
| `Disconnect` | ulong connection · string | empty body | (confirmed) |
| `Perform` | ulong connection · string · ulong `reply_capacity` · seq<octet> `command` | seq<octet> `command` (the reply) · seq<octet> `back_channel` | (confirmed) |
| `Notify` | ulong connection · string · seq<octet> `data` | seq<octet> `back_channel` | (confirmed) |
| `Reconnect` | ulong connection · IOR `callback` · string | boolean | (confirmed) |

### 1.4 Operation semantics

**`Connect`** opens a logical connection.
- The callback IOR names the client's own object. The server uses this IOR, and not the TCP source address, when it calls the client back. (confirmed)
- The `identity` octet sequence carries the client identification block on input and the server identification block on output. Both use the layout already captured in NET-02, with strings XOR-ed with `0x5A`. (confirmed)
- The result is a server-chosen 32-bit connection id. Every later call quotes it. (confirmed)
- The client may call `Connect` twice in one session (NET-02 B-1). (confirmed)
- A `Tickle` or `Perform` quoting a connection id the server did not issue (for example after a server restart) gets the system exception `BAD_PARAM`, minor 0, completed NO, even on a fresh TCP connection. FileMaker Pro then makes a new `Connect`. (confirmed against FileMaker Server 26)

**`Disconnect`** drops the connection id. The TCP connection stays open and can carry a new `Connect`. (confirmed)

**`Tickle`** is the keep-alive. The client sends it after 60 s without traffic.
- Its input is the 10-octet idle block of §3.3.
- Its output is a back-channel block (§3.4).
- (confirmed)

**`Perform`** runs one engine command, framed as in §2.
- The server must reject the call with the system exception `BAD_PARAM` if either of these is outside **20 … 2 097 152** (0x200000) octets:
  - `reply_capacity`;
  - the length of `command`.
- (confirmed)
- `reply_capacity` is the largest reply the client accepts. The server builds its reply in a buffer of that size, then trims it to the bytes actually used. (confirmed)
- The second output is the back-channel block (§3.4). The host uses it to piggy-back pending messages for this client on every reply. (confirmed)
- The value of `reply_capacity` changes per command. 9 001 and 1 053 538 have been seen. (confirmed)

**`Notify`** is called by the **host**, on the client's own TCP connection, to deliver change notifications. `connection` is the client's connection id; `data` is a back-channel block with messages (§3.4). The client answers with its own back-channel block (`FE 00` …). (confirmed, [notifications.md](notifications.md) §2)

**`Reconnect`** re-attaches an existing connection id after a network loss, with a new callback reference. It returns TRUE on success. (to verify: it was not used. After a lost TCP connection, FileMaker Pro 26 simply sent its next `Perform` with its old connection id on a new TCP connection, and the host accepted it; notifications.md §5)

### 1.5 Server-to-client calls

- The client's first request on a TCP connection carries the `BI_DIR_IIOP` service context (id 5). The host then sends its own requests on that connection: a `LocateRequest` the first time, then `Notify` calls. Its request ids are odd (3, 5, 7 …). (confirmed, [notifications.md](notifications.md) §2.2)
- With FileMaker Server 26 and two clients, the host never opened a TCP connection of its own towards a client. (confirmed) NET-01 B-24 describes such a connection carrying `Perform` calls; when a host uses it is (to verify).
- The host-to-client opcodes `0xC0` and `0xBD` of §2.4 were not seen; change notifications are the `Notify` operation. (confirmed for these sessions)

## 2. Command layer (inside `Perform`)

### 2.1 Frame

Each `command` octet sequence, request or reply, has this layout:

```
+--------------------+-----------------------------------------------+
| 20-octet header    | argument stack (grows towards the end)        |
+--------------------+-----------------------------------------------+
```

The header uses big-endian integers. (confirmed)

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0 | 1 | opcode | command code, a **signed** octet (§2.4) |
| 1 | 1 | task | client task / thread tag |
| 2 | 2 | transaction id, high part | BE u16 |
| 4 | 4 | transaction id, low part | BE u32 |
| 8 | 4 | session id | BE u32 |
| 12 | 4 | file id | BE u32, the hosted file targeted (0 before an open) |
| 16 | 4 | idle time | BE u32, client idle time |

- The field order and sizes are (confirmed).
- The exact use of the task and transaction fields is (to verify).

### 2.2 The argument stack (important)

The body after the header is a **LIFO stack**, not a forward-read record. (confirmed)

- The sender pushes values one after another, appending each at the end.
- The receiver pops them **from the end**: the last value pushed is the first read.
- An encoder must therefore write the arguments in the reverse of the order in which the handler reads them.

Primitive encodings on the stack. All are big-endian with no padding. (confirmed)

| Type | Encoding (in push order) |
|---|---|
| u8 / bool | 1 octet |
| u16 / i16 / UTF-16 code unit | 2 octets BE |
| u32 / i32 | 4 octets BE |
| u64 / i64 | 8 octets BE |
| raw bytes of known size | the bytes as-is |
| text | the text compressed with **SCSU** (Unicode Technical Standard #6), then a BE u32 octet count pushed **after** it, so that the reader pops the length first |

- The stack, header excluded, is capped at 1 MiB (0x100000). (confirmed)
- A pop past the bottom yields zeros, not an error, so robust handlers must check lengths themselves. (confirmed)

### 2.3 Reply

The reply is written into the same frame.
1. The handler pops its arguments.
2. It pushes its results.
3. It returns the frame, trimmed to the top of the stack.
4. The 20-octet header stays in front.

This description is (confirmed). In detail:
- The reply octet sequence is the host buffer **from offset 0** up to the top of the stack. No separate reply header is sent. A handler that pushes nothing returns the unchanged 20-octet request header. A handler that pushes results overwrites the buffer from offset 0. (confirmed)
- For most commands the top of the reply stack is a u16 FileMaker error code, 0 = OK. Seen for `0x4D`, `0x4E`, `0x50`, `0x3F`, `0x5A`, `0x5C`, `0x56`. (confirmed)
- Per-opcode layouts are in [commands.md](commands.md).

### 2.4 Opcode table

The opcode is the first header octet.
- Positive codes go from client to host.
- Negative codes, shown here as their unsigned octet, go from host to client over the callback connection.

The names are this project's own. The codes are (confirmed). The one-line purposes are (confirmed) where marked ✓, otherwise (to verify).

| Code | Name (ours) | Purpose | |
|---|---|---|---|
| `0x0D` | UPLOAD_TO_HOST | write a set of tree entries (records, schema items) back to the host | ✓ |
| `0x0E` | UPLOAD_LIST_TO_TEMP | upload a list to a host temporary area (e.g. a found set) | |
| `0x0F` | DOWNLOAD_FROM_HOST | read tree entries under a key | ✓ |
| `0x14` | ESS_GET_DSN_LIST | external SQL sources: list DSNs | |
| `0x15` | ESS_CONNECT | external SQL sources: connect | |
| `0x16` | ESS_COMMAND | external SQL sources: command | |
| `0x17` | ESS_QUERY | external SQL sources: query | |
| `0x3C` | LOCK | request a lock on a key path | ✓ |
| `0x3D` | LOCK_UPGRADE | upgrade a held lock | ✓ |
| `0x3E` | UNLOCK | release a lock | ✓ |
| `0x3F` | REQUEST_NOTIFICATION | subscribe to changes under a key path (a "notify" lock) | ✓ |
| `0x41` | KILL_ALL_LOCKS | drop every lock of the session | ✓ |
| `0x42` | LOCK_FINISHED | end of a lock wait / continuation | |
| `0x46` | COMMIT_RECORDS | commit a transaction of record changes | ✓ |
| `0x47` | CREATE_RECORD | allocate a new record id in a table | ✓ |
| `0x48` | NEXT_SERIAL | get the next auto-enter serial value | ✓ |
| `0x49` | UPDATE_TABLE | carry out a table's pending field changes after a schema edit ([schema.md](schema.md)) | ✓ |
| `0x4B` | CONNECT_TO_SERVER | host-level sign-in with credentials, not tied to a file (when it is used, e.g. before listing files, is to be verified) | ✓ |
| `0x4D` | GET_FILE_LIST | list hosted files (with thumbnails/options) | ✓ |
| `0x4E` | OPEN_FILE | open a hosted file by name; returns file id and the account features (guest, OAuth, ...) | ✓ |
| `0x50` | LOGIN | authenticate an account against an opened file | ✓ |
| `0x51` | LOGOUT | close the file for this session | ✓ |
| `0x52` | HOST_TIMESTAMP | host date/time | ✓ |
| `0x53` | GET_FILE_SIZE | size of a hosted file | ✓ |
| `0x54` | GUEST_COUNT | number of connected guests | ✓ |
| `0x55` | BUILD_INDEX | ask the host to build a field index | ✓ |
| `0x56` | QUERY | run a find program on the host and return matching ids | ✓ |
| `0x57` | ADJUST_REFCOUNT | adjust the reference count of a shared item | |
| `0x58` | UPLOAD_BINARY | upload container data | ✓ |
| `0x59` | COMPARE_MOD_COUNTS | check whether cached entries are still current | ✓ |
| `0x5A` | DOWNLOAD_WITH_LOCK | read entries and lock them in one step | ✓ |
| `0x5B` | UPLOAD_WITH_LOCK | write entries under a lock | ✓ |
| `0x5C` | DOWNLOAD_LIST | read a list of entries (between two keys) | ✓ |
| `0x5D` | DOWNLOAD_FROM_TEMP | read from the host temporary area | |
| `0x5F` | DOWNLOAD_FILE | download a whole file | |
| `0x60` | DOWNLOAD_THUMBNAIL | container thumbnail | ✓ |
| `0x61` | VERIFY_CONTAINER | check external container data | |
| `0x62` | GET_CONTAINER_URL | streaming URL for container data | ✓ |
| `0x63` | TRANSFER_CONTAINER | transfer container data | |
| `0x66` | CHANGE_SESSION_NAME | set the session/user display name | ✓ |
| `0x67` | TRANSACTION_INFO | transaction state query | |
| `0x69` | SCRIPT_RESULT_TO_CLIENT | result of a script run on the host | ✓ |
| `0x9B` | CANCEL_QUERY | cancel a running `0x56` | ✓ |
| `0xBD` | NOTIFY_CONFLICT (host→client) | tell a lock holder that another session wants the item | ✓ |
| `0xC0` | NOTIFY (host→client) | change / lock notification for a key path | ✓ |
| ? | PERFORM_SCRIPT_ON_HOST | registered only by the server process; code not yet extracted | |
| ? | SEND_PASSCODE_EMAIL | registered only by the server process; code not yet extracted | |

An unknown opcode is refused with an error reply. (confirmed)

### 2.5 Authentication commands

`CONNECT_TO_SERVER`, `GET_FILE_LIST` and `LOGIN` carry an account name and a password.
- These credentials are protected inside the frame with a per-connection key, so they never appear in clear. (confirmed)
- The protection scheme, how the host recovers the credentials and how it checks them against the file are in [authentication.md](authentication.md). (confirmed)

What the host does with the credentials is (confirmed):
- it looks the account up in the opened file's account catalogue;
- it checks the password against the stored verifier;
- it checks that the privilege set has the `[fmapp]` extended privilege;
- it applies the lock-out after repeated failures;
- it answers with a FileMaker error code: 0 = OK, 211 = password expired, 212 = invalid account or password (NET-04).

The login type is one of:
- normal login;
- test-only check (validate without opening);
- re-login after reconnect.

(confirmed)

## 3. Auxiliary blocks

### 3.1 Client identification block (`Connect` input)
See NET-02 B-2b. It holds the machine name, licence data, the client product/version (`Pro 26.0.1`), the MAC list and a machine id, as XOR-`0x5A` strings. A server only needs to accept it. (confirmed)

### 3.2 Server identification block (`Connect` output)
See NET-02 B-4. Its first 16 octets are the **connection salt** used to protect credentials ([authentication.md](authentication.md)). They are random per `Connect`, and the connection id is close to their first u32 read little-endian. Two more opaque octets follow. Then come the server name, the product string (`Server 26.0.3`), a server id and `key=value;` properties (`port`, `ssl`, `clientPort`, `clientSSL`, `authID`), as XOR-`0x5A` strings. (confirmed)

### 3.3 Idle block (`Tickle` input), 10 octets, big-endian

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | session id (observed 1) |
| 4 | 4 | seconds idle / since connect |
| 8 | 1 | task |
| 9 | 1 | always 0 |

(confirmed)

### 3.4 Back-channel block (`Perform` / `Notify` / `Tickle` output)

**Nothing pending.**
- Length 2 to 5 octets: `FE`, then one octet giving the host CPU load in percent, then 0 to 3 **random** filler octets. (confirmed)
- This explains the captured replies `FE 01`, `FE 01 DB 8F`, and so on. A server may always send `FE 00`. (confirmed)

**Messages pending.**
- `FF 00`, then for each message: BE u32 message code, BE u16 data length, the data. (confirmed)
- The block is capped at about 32 KiB. (confirmed)
- Change notifications use this layout inside `Notify`: codes `0x101` record created, `0x201` record modified, `0x401` record deleted, `2` structure item replaced, `3` structure edit finished; the data layout is in [notifications.md](notifications.md) §3. (confirmed)
- Other codes (alerts, file closing, server shutdown) are (to verify).

### 3.5 Timing constants
These are host-side constants:

| Constant | Value |
|---|---|
| client keep-alive interval | 60 s |
| client keep-alive timeout | 60 s |
| server keep-alive interval | 125 s |
| server keep-alive timeout | 125 s |
| network call timeout | 30 s |
| notification coalescing delay | 250 ms |
| wait before forced termination | 60 s |

(confirmed)
