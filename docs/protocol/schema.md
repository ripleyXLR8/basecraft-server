# Schema edits on a hosted file

What FileMaker Pro 26 sends when its user changes the structure of a file hosted by FileMaker Server 26: Manage Database (fields, tables, relationships), Layout mode, the Script Workspace and Manage Value Lists. What the host does with it, and what the host changes in the file by itself.

Observed between FileMaker Pro 26.0.1 and FileMaker Server 26.0.3 on a test file (tables Contacts and Orders, five records each), one capture per kind of edit, with a copy of the hosted file taken from the server before and after each edit. The uploads of the client, applied to the "before" copy as described here, give the "after" copy octet for octet, except for the cases listed in §6.

Tags: **(confirmed)** seen in the captures and consistent across them; **(to verify)** fits the bytes, needs a targeted capture.

Conventions: keys are written as in [commands.md](commands.md) (`[129].[3]` = the field catalogue of table 129). A *stream* is the tree encoding of commands.md. Octets are hexadecimal.

## 1. The sequence

Every structure change follows the same pattern (confirmed):

1. `LOCK` `0x3C` type 9 on `[8]`, the schema lock, held while the dialog is open. Then `LOCK` type 9 on each item the dialog may change (`[129].[3]` for the fields of a table, `[3].[17]` for the table occurrences, `[17].[5].[S]` for a script).
2. The client re-reads what it is about to change with `DOWNLOAD_FROM_HOST` `0x0F`, and checks catalogue counters with `QUERY` structure steps (§5).
3. On OK: per item, `LOCK_UPGRADE` `0x3D` to type 10, `UPLOAD_TO_HOST` `0x0D` (§2), `UNLOCK` `0x3E`.
4. For each table whose fields changed: `UPDATE_TABLE` `0x49` (§4).
5. `UNLOCK` of `[8]`.
6. FileMaker Pro then fixes the layouts that show the changed fields: per layout, `LOCK` of `[4].[5].[L]` and of the layout catalogue `[4].[1]`, `0x3D`, `0x0D` of the layout, two value uploads into `[4].[1]` (key 0 and the modification count, key 252), `UNLOCK`. This may repeat two or three times, then a second round of steps 1–5 on the field catalogue.

The host announces each item uploaded under a lock when it is unlocked, and `[8]` when the schema lock goes ([notifications.md](notifications.md) §3). (confirmed)

What each edit uploads (`0x0D` unless noted; confirmed):

| Edit | Uploads |
|---|---|
| Add a field | `[3].[17]`, `[T].[3]`, `0x49 [T]`; the current layout `[4].[5].[L]` (the new field is placed on it) |
| Rename a field | `[T].[3]`; the layouts that show it |
| Change a field type | `[3].[17]`, `[T].[3]` with a pending change (§4), `0x49 [T]`; layouts |
| Change field options | `[3].[17]`, `[T].[3]`; a new catalogue `[38]`; `0x5B` on `[2].[24]` (a value, unchanged) and `[2].[6168]` (removed); layouts |
| Delete a field | `[3].[17]`, `[T].[3]` with a pending deletion, `0x49 [T]`; layouts |
| Add a table | `[3].[16]` (tables), `[3].[17]`, `[T].[3]` of the new table with one pending entry per default field, `0x49 [T]`; a layout id from `QUERY` (§5), the new layout `[4].[5].[L]`, the layout catalogue `[4].[1]` |
| Add a relationship | a font record inserted by `QUERY` into `[25].[5]`, `[25].[1]`, `[3].[251]` (relationships), `[3].[17]` |
| Edit a layout in Layout mode | `[4].[5].[L]`, values of `[4].[1]` |
| Create a script | a script id from `QUERY`, `[17].[5].[S]` and `[17].[1]`, twice |
| Edit a script | `[17].[5].[S]`, `[17].[1]` |
| Create a value list | the list inserted by `QUERY` into `[33].[5]`, `[33].[1]` |
| Add a stored calculation | as "add a field", with a pending change; `LOCK` type 9 of the table's records node `[T].[5]` around it |

## 2. `UPLOAD_TO_HOST` `0x0D` and `UPLOAD_WITH_LOCK` `0x5B`

Request stack, from the top (confirmed):

| Field | Content |
|---|---|
| key | the target key |
| u8 | kind: low 7 bits 0 = remove the key, 1 = set a value, 2 = replace a sub-tree. Bit 7: set by `0x0E` uploads (`82`), meaning to verify |
| u16 + octets | the value (kind 1), else length 0 |
| key | a second key, empty (`00`) in every capture |
| u16 | `ff ff` |
| 16 octets | zero |
| u32 + octets | the stream (kind 2), else length 0 |

This is also the layout of `0x0E` UPLOAD_LIST_TO_TEMP; the "u32 `0x82` / `0x02`" of earlier notes is the empty second key, the empty value and the kind. (confirmed)

- **Kind 2** replaces the whole sub-tree at the key with the stream: every entry under the key goes, the stream's entries come in. The stream holds the full catalogue (all fields of the table, the whole layout), not a difference. (confirmed)
- **Kind 1** sets one value: the key's last component is the value's key in its parent node; the octets are stored as they come (`01 0a`, a length-prefixed integer, for a modification count). `[4].[1].[0]` = `01 02` sets key 0 of `[4].[1]`. (confirmed)
- **Kind 0** removes the key: `[2].[6168]` in the captures (a key the file did not have). (confirmed for the shape; to verify on an existing key)

Reply: 20 zero octets, `ff ff 00` (`0x0D`); the same followed by `00 00` (`0x5B`). (confirmed)

`0x5B` carries the same stack and was seen for `[2].[24]` (kind 1, the value the file already held) and `[2].[6168]` (kind 0). (confirmed)

## 3. Reads during an edit

- `0x0F` DOWNLOAD_FROM_HOST: the request is the one of `0x5A` (20 zero octets, `ff ff 00`, the key). The reply for a node is the reply of `0x5A` **without** the final u16 error: the stream, u32 length, 21 zero octets, u8 `02`. (confirmed for a node; to verify for a value and a missing key)
- `0x5A` for a value (a key naming a value of its parent node, e.g. `[2].[24]`): 20 zero octets, `ff ff 00`, the value, **u16** length, u8 `01`, u16 error 0. (confirmed; earlier notes said u32)
- `0x59` COMPARE_MOD_COUNTS, sent right after `LOGIN` when the client has the file's structure in its local cache (confirmed):
  - request stack, from the top: u32 file id, u8 `00`, `ff ff`, 16 zero octets, u32 length, a stream;
  - the stream mirrors the file's catalogues: at a node `[P]`, value 1 is the client's copy of the modification count of `[P].[1]` (key 252), and at `[P].[5]` value *i* (or a long key, e.g. `d0 00 01` for a table occurrence) the count of the item `[P].[5].[i]`. Counts are length-prefixed integers. A bare id (a data item: `00 01`, `08 00 05`) is listed without a count;
  - reply: the stream of the counts that changed, with the host's value, then u32 length and 19 zero octets. A node the file lacks (`[16]`, `[32]` in the test file) is answered with count 0 (`01 00`). With nothing changed the stream is `80 40`;
  - the client then re-reads what is listed. A wrong reply leaves the client on a stale copy: basecraft-server's earlier fixed `80 40` reply plus the u32 value length above made FileMaker Pro loop on `0x5A [2].[24]` when it reopened a file whose structure had changed.

## 4. `UPDATE_TABLE` `0x49`

Request stack: the table key (`02 80 01 03` = `[129]`). Reply: empty (zero octets). (confirmed)

The client writes the work the host has to do into the field catalogue it uploads: node `[T].[3].[1].[253]`, one value per field, key = field id, u32 flags. (confirmed)

| Flags | Seen for | What FileMaker Server did |
|---|---|---|
| `c0` | a field's type changed; a stored calculation added; a stored calculation's formula changed | computed the calculation for every record and stored it, adding 1 to each record's modification count (key 252); nothing for an empty data field or an unstored calculation |
| `1e1` | a field deleted | removed the field's values from every record, adding 1 to each record's modification count |
| `90`, `80` | the default fields of a new table (`90` for the primary key) | created `[T]`, `[T].[1]` and, for the `90` field, an empty index node `[T].[1].[F]` (key 16 = 16 zero octets) |

Meaning of single bits (to verify): `01` deleted, `10` indexed, `40` values to recompute or convert, `80` new.

FileMaker Server also (confirmed):
- removed `[T].[3].[1].[253]` from the file;
- removed the record-list cache `[TO].[7]` of the table's occurrences (`TO` = `d0 hi lo`). FileMaker rebuilds it.

No other key of the file changed on the host's side in these sessions: catalogue counters, modification counts and indexes come in the client's uploads. (confirmed)

### 4.1 Stored calculations

- The host computes a new or changed stored calculation for the records that exist; the client does not upload these values. A value is stored as text in the record, like a typed value (`[129].[5].[1]` key 11 = `ADA` for `Upper ( Name )`); an empty result stores nothing. The new field gets no index. (confirmed)
- Around this, the client holds `LOCK` type 9 on the table's records node `[T].[5]`. When it unlocks `[T].[5]` after `UPDATE_TABLE`, the reply's back channel carries one `0x201` message whose key is `[T].[5]` (the records node, no record id), with the client's own subscription ([notifications.md](notifications.md) §3). The client then downloads the records it shows again and displays the computed values. (confirmed)
- Without that message, FileMaker Pro keeps showing the field empty until the record is read again. (confirmed with basecraft-server)
- When a record is edited later, the client computes its stored calculations itself and uploads them with the record (`UPLOAD_LIST_TO_TEMP`, then `COMMIT_RECORDS`): the host stores them as they come. (confirmed)
- Whether other clients of the file get the same message is to verify (one client in the captures); basecraft-server sends it to them too, as a `Notify`.

## 5. `QUERY` structure steps

The `0x56` program ([find.md](find.md) §2) has four more step opcodes (confirmed). Each writes key 0 of its destination node, a length-prefixed integer or a stored value:

| Opcode | Step | Keys | Result |
|---|---|---|---|
| `2a` | read a value | 1: the node's path, then the value's key (`[3].[17].[1]`, `[252]`) | the value as stored (`02 00 01 05` = `01 05`); nothing when it is missing |
| `29` | does a node exist | 1: the node's path | `01 01` or `01 00` |
| `2b` | allocate an id in a catalogue | 10: the catalogue C (`01 04` = layouts, `01 11` = scripts), 13 and 14: two destinations | 13: the new id = key 0 of `[C].[1]` + 1; 14: the catalogue's count (key 252 of `[C].[1]`) + 1 |
| `28` | insert | 1: a node of the program (`[2].[1]`), 2: a node of the file (`[25].[5]`) | the children of the program node are copied into the file node, which is created if needed |

basecraft-server carries out `28` and `2b` for accounts with full access only, except a font new to the file in `[25].[5]`, and the upload of `[25].[1]` that lists it, for an account that may create or edit records ([security.md](../admin/security.md) §2.10); `UPDATE_TABLE` also needs full access. Otherwise the reply is error 9. Uploads, `UPDATE_TABLE` and `28` are also refused after a lost lock ([notifications.md](notifications.md) §6).

The client opens every structure dialog with a `2a` + `29` pair on the catalogue it edits, and re-checks before writing. (confirmed)

## 6. Where the host goes beyond the uploads

| Case | FileMaker Server | basecraft-server |
|---|---|---|
| Pending changes (§4) | carried out | carried out |
| Stored calculation added or changed | values computed for every record | the same (§4.1), with BaseCraft's formula engine |
| Field values when a field is deleted | removed | removed, only when the field is no longer defined |
| `[TO].[7]` caches | removed | removed |
| Value spelling | `02 fc 01 0a` | the same (BaseCraft's encoding) |

## 7. basecraft-server

`crates/server/src/perform.rs` (`upload`, `update_table`, `compare_mod_counts`), `store.rs` (`Store::upload`, `insert`, `update_table`, `stale`) and `find.rs` (structure steps). Each upload is written to disk at once with the data-loss checks of the other writes (a file whose index does not reach every leaf is not rewritten; the new file is read back before it replaces the old one).

`calc.rs` reads a field's stored formula and evaluates it per record with BaseCraft's `fmformula` and `cal01` crates. Fields of the record's own table are read from the record; related fields, globals and variables read as empty (a stored calculation cannot use them).

Replayed on a copy of the test file, the uploads, `UPDATE_TABLE` calls and `QUERY` programs of all the captured edits give FileMaker Server's records, the computed stored calculations included, and identical `QUERY` replies. The replay test runs the whole session in order and compares the records with FileMaker Server's copy of the file after the session. (confirmed)

Not done: repeating stored calculations (only the first repetition is computed), and formulas that use functions BaseCraft does not evaluate (the value is then `?`).
