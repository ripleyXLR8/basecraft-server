# FileMaker hosting protocol: commands observed in a live session

This page gives, per opcode, the argument stack and the reply as seen in a live session between FileMaker Pro 26.0.1 and FileMaker Server 26.0.3: open a hosted test file, browse, switch layout, find, sort, edit and commit, create and delete a record, run a script, close. It complements the frame description of [interfaces.md](interfaces.md) §2.

Tags:
- **(confirmed)**: seen in the capture, and consistent across every instance.
- **(to verify)**: an interpretation that fits the bytes but still needs a targeted capture.

Conventions:
- Stacks are listed **from the top**, the first item popped by the receiver. On the wire this item sits at the **end** of the octet sequence.
- Texts are SCSU, XOR-ed with `0x5A`, under a big-endian u32 octet count (`text`). Protected texts are described in [authentication.md](authentication.md).
- `key` is a tree key, §1.2. `err-info` is the 22-octet block of §1.3.
- All examples come from a test file (tables Contacts and Orders) and test accounts.

## 1. Common elements

### 1.1 Replies

- The reply octet sequence is the host's command buffer **from offset 0** up to the top of its stack. There is no separate reply header. (confirmed)
  - A handler that pops its arguments and pushes nothing leaves the 20-octet request header in place, so the reply equals that header. `UNLOCK` behaves this way. (confirmed)
  - A handler that pushes results writes them from offset 0, over the request header. (confirmed)
- For most commands the **top** of the reply stack is a u16 FileMaker error code, 0 = OK. Seen for `0x4D`, `0x4E`, `0x50`, `0x3F`, `0x5A`, `0x5C`, `0x56`. (confirmed for these; to verify for the others)
- `reply_capacity` was 1 048 876 for downloads and queries, and 72 to 9 001 for small commands. (confirmed)
- The largest reply was 4 667 octets. No GIOP fragment appeared. (confirmed)

### 1.2 Tree keys on the stack

A key names a node of the file's internal tree, the same paths BaseCraft's file reader uses (`docs/FORMAT.md`, "Path integers").

```
for each path component:  u8 length | the component as a path integer (1 to 3 octets)
then, on top:             u8 total octet count of the above
```

Examples (confirmed):

| Octets on the wire (bottom → top) | Path |
|---|---|
| `01 02` `02` | `[2]` (file information) |
| `01 17 01 01 01 01` `06` | `[23].[1].[1]` (accounts) |
| `01 11 01 01` `04` | `[17].[1]` (scripts) |
| `02 80 01 01 0d` `05` | `[129].[13]` (first table's data area) |
| `02 80 01 01 05 01 05` `07` | `[129].[5].[5]` (record 5 of the first table) |

The path-integer spelling matches BaseCraft's reader: one octet below 128, `80 xx` for 128 to 383. (confirmed)

### 1.3 Error-information block

Many requests carry 20 zero octets followed by `ff ff`, deep in the stack. Replies to upload and commit commands are exactly this block plus one octet (`00`). (confirmed)
- Its role, probably an error or progress record that the handler fills in, is (to verify).

## 2. Session sequence (open → edit → commit)

What the client sent, in order. "→ n" gives the reply size in octets.

| Step | Commands |
|---|---|
| Connect | `_is_a`, `Connect`, `Disconnect`, (user accepts the unencrypted link), `_is_a`, `Connect` |
| List files | `0x4D` ×3: no credentials → error 18; operating-system identity → 9; again → 9. Then typed account → 0 + list |
| Open | `0x4E` OPEN_FILE → file id 6 |
| | `0x5A` DOWNLOAD_WITH_LOCK `[2]` → 1 268 (file information, holds the login `file_value`) |
| | `0x3F` REQUEST_NOTIFICATION → `00 00` |
| | `0x5A` `[23].[1].[1]` → 182 |
| Login | `0x50` LOGIN, automatic attempt with the OS user → 212; user typed a wrong password → 212; correct password → 0 |
| Structure | `0x5A` on, in order: `[23].[1].[5].[2]` (the logged-in account's own entry, verifier included), `[3]`, `[33]`, `[64]`, `[17].[1]`, `[6].[1]`, `[23].[3].[1]`, `[23].[3].[5].[1]`, `[23].[3].[5].[10]`, `[65]`, `[4].[1]`, `[4].[5].[1]` (first layout), `[6].[5].[1]`, `[25]`, `[129].[13]`, `[129].[3]`, `[129].[5].[1]` (first record), `[130].[3]`. Replies of 36 to 4 667 octets |
| First found set | `0x56` QUERY → record ids; `0x5C` DOWNLOAD_LIST of the records; `0x5A` of the portal's related records |
| Next record | per record: `0x5A` `[129].[5].[R]`, `0x56` (portal's related ids), `0x5C` (related records) |
| Other layout | `0x5A` `[4].[5].[2]` → 2 076 (the layout), `0x5A` `[130].[13]` |
| Find | `0x56` QUERY (the find request) → ids; `0x5A` of the found record; `0x56`, `0x5A` for its portal |
| Sort | one `0x5A` on five records; on 3 000 records one `0x5C` DOWNLOAD_LIST of the whole found set. The sort itself happens on the client (confirmed, [find.md](find.md) §7) |
| Summary fields | one `0x56` with a summary step per summary field, while the found set is unsorted ([find.md](find.md) §6) |
| Value list from a field | one `0x56` with a value-list step the first time the list is needed; related values only: a join step and `0x5C` of the related records; custom values: nothing ([find.md](find.md) §8) |
| Edit | the first keystroke sends `0x3C` LOCK on `[129].[5].[5]` |
| Commit | `0x0E` UPLOAD_LIST_TO_TEMP (the changed fields), `0x46` COMMIT_RECORDS, `0x67` TRANSACTION_INFO. No UNLOCK: the commit releases the record lock (confirmed) |
| New record | `0x47` CREATE_RECORD → record id; `0x48` NEXT_SERIAL; `0x56`; on commit `0x0E`, `0x46` |
| Delete | `0x3C` LOCK on the record, then `0x46` COMMIT_RECORDS; `0x56` refreshes the found set |
| Script workspace | `0x5A` `[23].[4]`, then `[17].[5].[1]` (the script) when it is run |
| Run a script | no command beyond the downloads its steps need. Client-side steps run on the client (confirmed for Go to Layout, Show All Records, Go to Record) |
| Perform Script on Server | `0x1E` (below) |
| Schema change | `0x3C` on `[8]` and the items, `0x0F`, `0x56` structure steps, `0x52` HOST_TIMESTAMP; on OK per item `0x3D` LOCK_UPGRADE, `0x0D` UPLOAD_TO_HOST, `0x3E` UNLOCK; `0x49` UPDATE_TABLE; `0x3E` on `[8]`. Details per edit in [schema.md](schema.md) |
| Insert into a container | `0x58` UPLOAD_BINARY (the data, or for more than about 1 MB a reference to a file uploaded beforehand over HTTPS), `0x5C` DOWNLOAD_LIST kind 1 of the new item, then the record commit (`0x0E`, `0x46`). Replace: `0x61`, `0x57` +1 on the old item, `0x58`, `0x57` −1, and one more −1 at the commit ([containers.md](containers.md) §2, §5, §6) |
| Clear a container | Set Field `""` or the Delete key (Edit › Clear): `0x57` −1 on the item at the commit (the Delete key also +1 then −1 around the selection), then `0x0E` without the field and `0x46`. Deleting a record sends one −1 per container value before `0x46`. At 0 the host deletes the item and its external file ([containers.md](containers.md) §5) |
| Show or export a container | `0x5A` of the item's data stream, in pieces of at most 1 MiB; outside the file: `0x61` VERIFY_CONTAINER then `0x5F` DOWNLOAD_FILE ([containers.md](containers.md) §4) |
| Reopen with a cached structure | `0x4E`, `0x3F`, `0x5A [23].[1].[1]`, `0x50`, then `0x59` COMPARE_MOD_COUNTS instead of the structure downloads ([schema.md](schema.md) §3) |
| Idle | `Tickle` after about 60 s |
| Close the file | one `0x3E` UNLOCK, then the client resets the TCP connection. No `0x51` LOGOUT, no `Disconnect` (confirmed for "close the last window", which also quits) |

## 3. Opcodes

### `0x4D` GET_FILE_LIST
- Request: see authentication.md §3.1. (confirmed)
- Reply, from the top (confirmed):
  - u16 error: 18, 9 or 0;
  - `text` the host name;
  - then, when the error is 0, the file list. Per file: the file name as text, then flags and the file id. (to verify: exact layout. The test list held one file.)

### `0x4E` OPEN_FILE
- Request, from the top (confirmed):
  - u16 `0x0008` (options);
  - `text` the host address as typed;
  - `text` the file name with extension (`BCTest.fmp12`);
  - 12 zero octets.
- Reply, from the top (confirmed):

| # | Item | Example |
|---|---|---|
| 1 | u16 error | 0 |
| 2 | `text` host name | |
| 3 | u32 `open_value`, used by the LOGIN key | `87 86 5d 2f` |
| 4 | u8 | `00` |
| 5 | u32 **file id**, quoted in every later header | `00 00 00 06` |
| 6 | u16 | `00 09` |
| 7 | u8 | `00` |
| 8 | `text`, observed empty | |
| 9 | u32 account-feature flags (guest, OAuth, …) | `00 a1 00 00` |
| 10 | u64 (bottom) | `99 e2 b6 51 45 42 d8 45` |

The u64 is identical across connections. (to verify: what it identifies, for example the file's identity)

### `0x50` LOGIN
See authentication.md §3.2. (confirmed)
Below the u32 and u8 at the top come five texts: the client's user name (shown to other users in "record in use"), the file's `fmnet:` path, the language, the default printer and a version (`10.0`). (confirmed)

### `0x3F` REQUEST_NOTIFICATION
- Request, from the top (observed): `ff ff ff fd`, `06`, `00 00 00 00`, `00 00 00 01`, `ff ff ff ff`. The first is the subscription id echoed in each notification; the u8 followed the file id (6, then 7 in another session). (confirmed for the id; to verify for the others)
- Sent once per file, right after `OPEN_FILE`. What follows is in [notifications.md](notifications.md). (confirmed)
- Reply: `00 00`. (confirmed)

### `0x5A` DOWNLOAD_WITH_LOCK
- Request, from the top (confirmed):
  - `key`;
  - u8 `00`;
  - `ff ff` and 20 zero octets (§1.3).
- Reply:
  - the entries under the key, in the engine's own entry encoding. It starts with octet `80` followed by entry headers. (to verify: entry layout; it matches the key/value records of the file's leaf blocks)
  - The reply ends with `00 00 00 02 00 00`: u16 error 0 on top. (confirmed)

### `0x5C` DOWNLOAD_LIST
- Request, from the top (observed): `00`, a `key` such as `[129].[5]`, `ff ff`, 20 zero octets, then a list of record ids. (to verify: list encoding)
- Reply: the records' entries, then the u16 error 0. (confirmed)

### `0x56` QUERY
- Request, from the top: u8 `00`, `ff ff`, 16 zero octets, u32 length, a query program: steps under `[1]`, the client's inputs under `[2]`. A find is compiled by the client into index keys, key ranges and text patterns. (confirmed)
- Reply: the program's node `[3]` (the steps' record-id sets), u32 length, 19 zero octets; u16 error 0, also when nothing matches. (confirmed)
- Full layout, finder encoding and how the client combines requests, omit, constrain and extend: [find.md](find.md).
- Summary fields: a summary step, opcode `0f` ([find.md](find.md) §6). (confirmed)
- Value lists fed by a field: a value-list step, opcode `13` ([find.md](find.md) §8). (confirmed)
- Sort, Show All and Show Omitted send no QUERY. (confirmed)

### `0x3C` LOCK
- Request, from the top (confirmed for the shape):

| # | Item | Example |
|---|---|---|
| 1 | u16 lock type | `00 09` |
| 2 | u32 lock sequence number, incremented per request | `00 00 00 03` |
| 3 | u32 file id | 6 |
| 4 | u32 file id again (to verify) | 6 |
| 5 | `key` of the record | `[129].[5].[5]` |
| 6 | u8 (`01` for a record lock, `00` for a schema lock) | |
| 7 | u32 `ff ff ff ff` or 0 | |
| 8 | u64 owner tag | |

- Reply: `00 00` (granted), or a short status such as `01 00 02 00 00`. (to verify: the meaning of the five-octet form)
- Refused because another session holds the lock, from the top (confirmed, two clients, [notifications.md](notifications.md) §1): u16 **8003**; `text` the holder as `<user name> (<account>)`; u8 `00`. Example ` (Admin)` for a client with an empty user name: `00 7a721b3e37333473 00000008 1f43`.

### `0x3D` LOCK_UPGRADE
Same shape as LOCK, with lock type `00 09` and a u16 `00 0a` below it. Reply `00 00`. (confirmed for the shape)

### `0x3E` UNLOCK
- Request, from the top: u16 lock type, u32 sequence, u32 file id, `key`, u64 (zero). On close, a short form with no key. (confirmed for the shape)
- Reply: the unchanged 20-octet header (§1.1). (confirmed)

### `0x0E` UPLOAD_LIST_TO_TEMP
- Request, from the top: the `key` of the table's record area (`[129].[5]`), `00 00 82`, the error-information block, a u32 length, then the changed entries. The entries include the old and the new field text (here `Barbara`, `Cambridge`). (confirmed for the shape)
- Reply: the error-information block + `00`. (confirmed)

### `0x46` COMMIT_RECORDS
- Request, from the top: u32 commit sequence (1, 3, 4, 5 …), u16 `00 01`, the error-information block, u32 length, then a short list of the affected record ids. (to verify: the list encoding)
- Reply: the error-information block + `00`. (confirmed)

### `0x1E` PERFORM_SCRIPT_ON_SERVER
- Request, from the top: u16 `0` (wait for completion) or `1` (no wait); `key` of the script (`01 02` `02` = script 2); `text` the parameter; 8 zero octets. (confirmed)
- Reply with wait: u16 the server script's last error, `text` its `Exit Script` result, u32 0; the back channel carries the script's record changes and an end-of-script message `0x2000`. Without wait: 10 zero octets, and the same messages come later as a `Notify`. Details in [scripts.md](scripts.md). (confirmed)

### `0x67` TRANSACTION_INFO
- Request: three u32: commit sequence, `1`, file id. (to verify: order)
- Reply: u32 (observed `0x15` = 21). (to verify: meaning)

### `0x47` CREATE_RECORD
- Request: u32 `4`, u32 `1`, `key` of the table (`[129]`). (confirmed for the shape)
- Reply, from the top: `key` of the new record id (`[6]`), then u32 0. (confirmed)

### `0x48` NEXT_SERIAL
- Request: the table `key`, the new record `key`, zero padding, two u32. (to verify)
- Reply: 9 octets, `00 00 00 00 6c 00 00 00 01`. (to verify)

### `0x0D` UPLOAD_TO_HOST
Writes structure entries: removes a key, sets a value, or replaces a sub-tree. Layout and kinds in [schema.md](schema.md) §2. Reply: the error-information block + `00`. (confirmed)

### `0x49` UPDATE_TABLE
The table key; empty reply. The host carries out the pending field changes uploaded with the table's field catalogue ([schema.md](schema.md) §4). (confirmed)

### `0x52` HOST_TIMESTAMP
- Request: an empty stack.
- Reply: 10 octets, a u64 time followed by u16 error 0. (to verify: time unit)

## 4. Not seen in this session

- `0x51` LOGOUT, `0x41` KILL_ALL_LOCKS, `0x54`, `0x53`, `0x66`. (`0x59` COMPARE_MOD_COUNTS: see [schema.md](schema.md) §3.)
- `Reconnect`.
- Host→client calls: with one client there was nothing to notify. With two clients the host calls `Notify` on the client's own connection ([notifications.md](notifications.md)). (confirmed)
- Back-channel messages in `Perform` and `Tickle` replies: always `FE` + CPU + filler, also with two clients.

## 5. Confirmed by a session hosted by basecraft-server

FileMaker Pro 26.0.1 listed, opened, browsed, edited, extended and pruned a file hosted by basecraft-server with these layouts (confirmed). Stacks are written bottom → top, as they travel.

| Opcode | Request detail | Reply |
|---|---|---|
| `0x4D` refused | | `80 40`, u32 2, 21 zero octets, `text` host name, u16 error |
| `0x4D` | | a stream: per file `[i]` holding key 1 = u32 file id, `[7]` (folder: key 0 = two u32 sizes, key 1 = text), key 16 = file name, `[0x1898]` key 24 = the file's `[2]` key 24; then u32 length, 20 zero octets, u8 1, `text` host name, u16 0 |
| `0x4E` | | `open_value` may be any u32 and the u64 any value: FileMaker Pro derives the LOGIN key from what the host sends |
| `0x50` success | | the `key` of the account: its id in the file's account list, where FileMaker Pro looks up the privilege set. (confirmed: with the set's id + 1, as read before from accounts where both are equal, an account whose id differs cannot open the file) |
| `0x5A` node | | the entries under the key as one stream (the node's marker `80` first, then the entries with pushes and pops relative to the key, then one pop), u32 length, 21 zero octets, u8 2, u16 0 |
| `0x5A` value | the key names a value of its parent node | 20 zero octets, `ff ff 00`, the value, **u16** length, u8 1, u16 0 (a u32 length made FileMaker Pro loop on the download) |
| `0x0F` | as `0x5A` | as `0x5A` without the final u16 error |
| `0x5A` missing | | 20 zero octets, `ff ff`, 6 zero octets |
| `0x5C` | the id list is a stream of record-id set items | `80`, per record a push of its id and its entries, then a pop; one more pop; u32 length, 21 zero octets |
| `0x56` | find, projection, join, summary and value-list steps (find.md §2) | node `[3]` as a stream: `80`, per result `20 xx 80` + record-id set item + `40`, then `40`; u32 length, 19 zero octets. Byte-identical to FileMaker Server on all 144 captured programs (find.md §10) |
| `0x56` summary | summary step (find.md §6) | node `[3].[1]`: key 0 = u32 length + number text, key 0x12 = u32 21 |
| `0x1E` | as FileMaker Server ([scripts.md](scripts.md)) | result, last error, record messages and `0x2000` in the back channel; 10 zero octets without wait |
| `0x3C` | | an item lock that exists: the item's modification count (key 252) as a length-prefixed integer, u8 2, u16 0; missing item: `00 00 00`; other locks: `00 00` |
| `0x0E`, `0x0D`, `0x5B` | above `ff ff`: an empty second key, a u16-length value and u8 kind (`0x82`, `0x02`: replace a sub-tree), then the key ([schema.md](schema.md) §2) | `0x5B`: the `0x0D` reply and `00 00` |
| `0x49` | the table key | empty |
| `0x59` | u8 0 and the cached counts as a stream, u32 file id on top | the counts that changed, as a stream; u32 length, 19 zero octets |
| `0x0E` | the stream is the whole record (every value, and key 252) | |
| `0x46` | `[T].[5]` key R = `01` for a new record, `03` for a deleted one; `[T].[5].[R]` holding the set of changed fields for an edit. basecraft-server keeps a stored value that `0x0E` lacks and this set does not name ([security.md](../admin/security.md) §2.12) | refused (8003 or 306) when another session holds the record or changed it after this one lost its lock (basecraft-server's choice; to verify; [notifications.md](notifications.md) §6) |
| `0x55` | asked before the check of a field validated as unique (find.md §2, step `12`) | u16 0: nothing to build here |
| `0x48` | the key under the table key: the serial field's id (to verify: it equalled the new record's id in both sessions) | u32 0, `text` the serial value |
| `0x52` | | u8 8, an 8-octet timestamp index key (date, then seconds of the day), u8 9 |

Every list or program block has the same shape: the data, a u32 length, 16 zero octets, `ff ff` (the error-information block of §1.3).
