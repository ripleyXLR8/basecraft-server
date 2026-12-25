# Finds on the host: the `QUERY` program

FileMaker Pro does not send a find request as the user typed it. It compiles every request into a small **query program**: index keys, key ranges and text patterns, and sends it with `0x56` QUERY. The host runs the program over the file's indexes and answers with record-id sets. The client then does the rest (union of requests, omit, extend, sort, the 401 "no records" message). The same command asks the host for the value of a summary field over a found set (§6) and for the values of a value list fed by a field (§8).

Observed between FileMaker Pro 26.0.1 and FileMaker Server 26.0.3 on a test file (tables Contacts and Orders, five records each), with finds typed in Find mode, run by `Perform Find`, `Constrain Found Set` and `Extend Found Set` script steps, and by "Find Matching Records". Summaries, sorts and Perform Script on Server were observed in a second session on a table of 3 000 records with summary fields of every kind (§6, §7). basecraft-server answers all the captured programs octet for octet like FileMaker Server (§10). Value lists were observed in a third session, on lists fed by fields shown as pop-up menus, drop-down lists, checkboxes and radio buttons and read by `ValueListItems` (§8).

Tags: **(confirmed)** seen in the captures and consistent across them; **(to verify)** fits the bytes, needs a targeted capture.

Conventions: a *stream* is the tree encoding of [commands.md](commands.md) (`80` marker, `20 xx` push, `40` pop, values). A *path* such as `[2].[1]` names a node of the program tree. Octets are hexadecimal.

## 1. The request and the reply

Request stack, from the top (confirmed): u8 `00`, `ff ff`, 16 zero octets, u32 length, the program stream.

Reply (confirmed): the stream of the program's node `[3]` after the run, then u32 length, 19 zero octets (the last two are the u16 error, 0). The stream starts with `[3]`'s marker `80`, then one child per result, then one pop:

```
80  20 02 80 <record-id set> 40  [20 05 80 <set> 40 …]  40
```

- An empty result is an empty set: `80 20 02 80 40 40`, error 0. FileMaker Server does not return error 401; the client shows "no records match" by itself. (confirmed)
- Record-id sets use the file's set encoding: `00 rr` for a single record `rr`, `03 00 <u32 bitmap>` for records 0–31, bit *n* = record *n* (`03 00 00 00 00 3e` = records 1 to 5). (confirmed)
- Ids come in ascending order; the found set's order is the client's business. (confirmed)

## 2. The program tree

| Path | Content |
|---|---|
| `[1].[n]` | step *n*, run in ascending *n* (confirmed) |
| `[2]` | the client's inputs: find requests, record-id sets, join keys and predicates (confirmed) |
| `[3]` | the results the client gets back (confirmed) |

A step holds values by key (confirmed unless tagged):

| Key | Meaning |
|---|---|
| 0 | opcode (below) |
| 1 | source path, written as components `len bytes` (`01 02 01 01` = `[2].[1]`) |
| 2 | destination path (`01 03 01 02` = `[3].[2]`) |
| 3 | join predicate path (join steps) |
| 4 | u32 file id, as in the command header |
| 5 | table key (`02 80 01` = table 129) |
| 6 | projection description path (projection steps) |
| 7 | 16 octets, different for every program: a program identifier (to verify) |
| 13 | path of a record-id set the find is restricted to (constrain, omit) |

Opcodes:

| Opcode | Step | Seen when |
|---|---|---|
| `0a` | **find**: the records of the table that match every criterion of the request at the source | every find (confirmed) |
| `0b` | **projection**: carries the records of the source set to the next step; the source is an earlier step's result or a record-id set the client writes in `[2]` | a find on a related field; a portal two relationships away, from the first join's result (confirmed) |
| `0c` | **join**: the records of the table whose target field matches the source's keys | portals, related finds (confirmed) |
| `12` | **value in use**: 1 when a record of the table (key 5) holds the index key of the source in the field (key 9), but for the records at key 16 (the one being committed); the answer is key 0 of the destination, a length-prefixed 1 or 0 | before the commit of a record with a field validated as unique. Without an answer FileMaker Pro takes the value as unique. (confirmed with basecraft-server's answer; FileMaker Server's was not captured) |
| `0f` | **summary**: the value of a summary field over a found set (§6) | a layout or a calculation showing a summary field while the found set is not sorted (confirmed) |
| `2b` | allocation of new catalogue ids, not a find | when a script is created (confirmed; [schema.md](schema.md) §5) |
| `13` | **value list**: the values of a field, one per index key, for a value list fed by that field (§8) | a layout showing a field with a value list, a drop-down list or pop-up menu opened, `ValueListItems` (confirmed) |
| others | combine and invert record sets, sort, lookups | not seen: a sort sends no program (§7) |

### 2.1 Find step

- The source node (`[2].[1]`) holds one value per criterion, keys 1, 2, …; each value is a **finder** (§4). A record must match every finder of the request. (confirmed)
- Without key 13 the find runs over all the records of the table (`[T].[13]`). With key 13 it runs over the set the client wrote there, for example `[2].[2]` = `00 00 00 3c` (records 2 to 5); the result is written to `[3].[3]`. (confirmed)

### 2.2 How the client uses find steps

| User action | Programs sent | What the client does with the replies |
|---|---|---|
| One request | one find | shows the set (confirmed) |
| Several requests | one find per request | union (confirmed) |
| Include + omit request | a find for the include request, then a find for the omit request restricted to its result (key 13) | removes the second set from the first (confirmed) |
| Omit request alone | one find | removes it from all records (confirmed) |
| Constrain found set | a find restricted to the found set (key 13) | the reply is the new found set (confirmed) |
| Extend found set | a plain find | union with the found set (confirmed) |
| Find Matching Records | a plain find on the field's value | (confirmed) |
| Sort | no program: `0x5C` DOWNLOAD_LIST of every record of the found set (3 000 records: one request, a 76 KB reply), then the client sorts | client side, also for 3 000 records (confirmed, §7) |
| Show All, Show Omitted | nothing (all records come from `[T].[13]`) | client side (confirmed) |
| Find on a related field | find on the related table, projection, join back to the layout's table | the join result (`[3].[5]`) is the found set (confirmed) |

## 3. Indexes

A field's index is the node `[T].[1].[F]`: sub-index `[0]` holds whole values, `[1]` words, then one node per key holding the record-id set. Keys are BaseCraft's index keys: `01` + collation weights for text, the number and date keys for numbers and dates, `01` alone for empty values, `fe ff` for values that do not convert. (confirmed)

- FileMaker Server builds an index the first time a find needs it, and stores it in the file. (confirmed: fields indexed "automatically" had an index after the session.)
- A stored calculation has its own index; an unstored calculation has none: the host evaluates its formula for each record and matches the results. (confirmed: FileMaker Server found `Len = 5` and `Len > 5` for `Len = Length ( Name )`)
- Dates stored in records are read in the file's date order (day first in the test file: the stored text `5/11/1930` is 5 November 1930, and the index key FileMaker Server built for it lies in November 1930); a value that does not convert is listed under `fe ff`. (confirmed)

## 4. Finders

```
u8   kind
u8   scope        0 words, 1 whole value, 2 whole repetition
u8   flags
key  table        u8 count, then components (`03 02 80 01` = [129])
key  field        (`02 01 08` = field 8)
u16  repetition   1
then, by kind: two keys (low, high), or a pattern (§4.3)
```

A key is a u8 octet count, then path components `len bytes`; finders use one component, the index key. (confirmed)

`scope` 0 reads the word sub-index `[1]`, 1 and 2 the value sub-index `[0]`. (confirmed)

### 4.1 Kinds

| Kind | Meaning | Examples (test data) |
|---|---|---|
| 0 | records under the low key | `=Helsinki` (word), `3` and `==3` in a number field, `11/5/1930`, `=` (low key `01`: empty) |
| 1 | all records but those under the low key | `*` (not empty: low key `01`) |
| 2 | records under every key between low and high | `Hel` (`01 hel` to `01 hel ff fe`), `2...4`, `<3`, `>=4`, `>M`, `A...H`, a year `1930`, `//` |
| 3 | records under every key that contains the low key's weights | `*sin*` |
| 7 | records sharing a key with another record (empty values excluded: to verify) | `!` |
| 8 | records whose value matches a pattern (§4.3) | added after a kind 2 or 3 finder for `==`, `*`, `@`, `#`, quotes |
| 9 | a date or time pattern with free components | `*/11/*` (§4.4) |
| 10 | duplicates but the first of each key | (to verify) |
| 4–6, 11, 12 | record-id match and range, index filters | (to verify) |

All confirmed except where tagged.

### 4.2 Flags (kind 2)

- bit 0: the low key is included; bit 1: the high key is included (`2...4` = 3, `<=2` = 2, `>=4` = 1, `<3` = 0). (confirmed)
- `<x` starts above `01` (empty values are not "less than"); `>x` ends below `fe ff` (values that do not convert are not "more than"). (confirmed)
- bit 7 marks a key finder that a pattern finder refines; bit 5 a field whose index the host computes (an unstored calculation). The host does not need either. (to verify)

### 4.3 Patterns (kind 8)

```
u16  n
n × u8 element type: 0 text, 1 one character (@), 2 one digit (#),
                     3 any characters (*), 4, 5 (to verify),
                     6 start of a word
then for each text element: u8 quoted (1 for a text in quotes),
     text: length, SCSU octets XOR 5A, u8 style (0)
```

The text length is one octet below `80`; two octets (`80`–`bf`, 14 bits), `c2` + u16 or `c4` + u32 for longer texts (to verify: only one-octet lengths seen).

A record matches when one word (scope 0) or the whole value (scope 1, 2) matches the whole pattern, letters compared as the index compares them (case and accents by the field's index language). (confirmed by results)

Element 6 comes before a text when the typed criterion holds punctuation, such as `S-two`: what follows starts a word. A server that takes it for a text finds nothing. Read here as: no letter or digit just before, when the text that follows starts with one; 10 of 12 criteria with punctuation then find what the same file finds on disk. `S.two` and `two's` still find nothing. (confirmed by results)

Examples: `==Helsinki` = text `Helsinki`, scope 2; `H*i` = text `H`, any, text `i`; `Lond@es` = `Lond`, one, `es`; `"otter"` = quoted `otter`, any (no record: quotes do not reach inside a word); `Item#` = `Item`, digit. (confirmed)

### 4.4 Date and time patterns (kind 9)

A date with a free component, such as `*/11/*`, is sent as kind 9. A pattern that fixes the year, such as `*/11/1930`, is sent as a kind 2 key range instead (1 to 30 November 1930). (confirmed)

After the common part (scope 1, rep 1), from one capture:

```
u8   1                    (to verify)
u16  1                    (to verify)
then per range:
  u8   0f, u8 07 or 05, u32 0      (to verify)
  low point, high point
  u16  1                  (to verify)
```

A point is seven u16 (year, month, day, 0, hour, minute, second) and a u32 (microseconds). `*/11/*` gave two ranges: `07`, 1-1-1 00:00:00 to 4000-12-31 23:59:59.999999 (any date), and `05`, 1-11-1 00:00:00 to 4000-11-31 23:59:59.999999 (the month is 11). (confirmed for these bytes)

FileMaker Server answered the records whose date has every component inside every range, component by component: month 11 here, any day and year. (confirmed for one pattern; other components, times and timestamps to verify)

## 5. Join step

- Key 3 names a node whose values 1, 2, … are the predicate's pairs: u8 comparison, key of the target field (in the step's table), key of the source field. (confirmed for `=`; a two-pair `≥`/`≤` relationship came as values 1 and 2)
- The comparison codes are the ones the file stores for the relationship: 0 `=`, 1 `≠`, 2 `<`, 3 `≤`, 4 `>`, 5 `≥`, 6 `×`, in the relationship's order, read as `source op target` when the source table is the relationship's left side. (confirmed for codes 5 and 3 sent by FileMaker Pro 26; the answer of FileMaker Server and the order when the relationship is walked from its right side to verify)
- For a portal the source is `[2].[1]` with the keys of the current record: `[2].[1].[1].[source field]` holds the index keys as key-only values. (confirmed)
- After a projection the source is the projected set: the host takes the source field's keys of those records. (confirmed by results)
- The result is every record of the table whose target field has one of the keys, in the value index. (confirmed)

## 6. Summary step

A summary field on a layout, or a calculation that reads one, makes the client send one program per summary field while it does not hold the found set's records (all records just shown, a found set fresh from a find). One step, opcode `0f`, and its own inputs in node `[1].[1].[1]`. (confirmed)

| Key | Meaning |
|---|---|
| 2 | destination, `[3].[1]` (confirmed) |
| 4, 7 | file id, program identifier, as in find steps (confirmed) |
| 5 | the table, one component written as a three-octet path integer: `d0 00 03` = table 131 (`80 03`) (confirmed) |
| 10 | the summary field: a key of the table, a key of the field, u16 repetition (`04 03 d0 00 03` `02 01 04` `00 01` = field 4 of table 131) (confirmed) |
| 11, 12 | `ff ff`, `00 00` (to verify) |
| 21 | length-prefixed integer: the current record's id, where a running total stops and whose value a fraction of total divides (to verify: 1 and 2 seen, each the id of the found set's first record) |
| 22 | length-prefixed integer, 1 in every capture (to verify) |

Node `[1].[1].[1]` (confirmed unless tagged):

| Path or key | Content |
|---|---|
| `[5]` | the found set, key 0 a record-id set (a bitmap for 750 of 3 000 records); empty: all the records of the table |
| key 2 | `00` when `[5]` holds a set |
| key 10 | the window's last sort, even when the found set is no longer sorted: u32 count, then per sort field its table key, field key, u16 repetition and options; the descending order changes one octet (to verify: the other octets) |
| key 240 | u32 0 (to verify) |
| `[9].[0]` | the summary values the client already has, by field id, as 17-octet numbers (Total `02 00 01 00 10 00 16 84 62 …` = 1 475 682); `[9].[255].[F]` likewise for running summaries (to verify). The host does not need them |
| `[254]` key 0x8003 | u32 1 (to verify) |

Reply (confirmed): node `[3].[1]` holding key 0, a u32 length and the value as text, and key 0x12, u32 21; then u32 length and 19 zero octets as for finds:

```
80 20 01 80 06 00 0b 00 00 00 07 "1475682" 03 12 00 00 00 15 40 40
```

The text is the number with `.` as decimal point whatever the file's locale, at most 16 decimals, no 0 before the point: `491.894`, `291.9447116645369719`, `.0002249807207786`. (confirmed)

What FileMaker Server answered over 3 000 records (amounts 1 to 999) and over 750 of them (confirmed):

| Summary | All records | Found set |
|---|---|---|
| Total | 1475682 | 375813 |
| Count | 3000 | 750 |
| Average | 491.894 | 501.084 |
| Maximum, Minimum | 999, 1 | 994, 2 |
| Standard deviation | 291.9447116645369719 | 294.3920433326452752 |
| Fraction of total | .0002249807207786 (the current record's 332 over the total) | .0008834180829295 |
| Running total | 332 (up to the current record, the first) | 332 |

Not captured: weighted averages, sub-totaled fractions, restarted running totals, lists, empty results, and a running summary over a sorted set (the client computes those itself, §7).

## 7. Sort, sub-summaries, GetSummary and Perform Script on Server

- **Sort** sends no program. The client downloads every record of the found set with `0x5C` DOWNLOAD_LIST (one request for 3 000 records) and sorts them itself. (confirmed)
- Once the client has the records, it computes summaries, running totals, sub-summaries and `GetSummary` itself: after a sort no `0f` step is sent, and its values differ from the host's only in the decimal separator, which the client localises. (confirmed)
- A find makes the found set unsorted again: the next summaries come from the host. (confirmed)
- An unstored calculation that reads a summary field (`cTot = Total`) is computed by the client from the summary value. (confirmed)
- **Perform Script on Server** is not a query program but its own opcode, `0x1E` ([scripts.md](scripts.md)).

## 8. Value-list step

A value list "from field" makes the client send one program with one step, opcode `13`, the first time it needs the list (a layout showing a pop-up menu, checkboxes or radio buttons, a drop-down list or pop-up menu opened, `ValueListItems`). The client keeps the reply: showing or reading the list again sends nothing, until the table changes. (confirmed)

| Key | Meaning |
|---|---|
| 2 | destination, `[3].[1]` (confirmed) |
| 4, 7 | file id, program identifier, as in find steps (confirmed) |
| 5 | the table, one length-prefixed component (`03 d0 00 03` = table 131) (confirmed) |
| 9 | the field, one length-prefixed component (`01 02` = field 2) (confirmed) |
| 10 | u8 1 in every capture (to verify) |
| 11, 12 | the second field's table and field, written like keys 5 and 9; absent without a second field (confirmed) |

The step has no source and no input node. The display style does not change the program: a pop-up menu, a drop-down list and a checkbox set fed by the same list send the same step. (confirmed)

What the client does on its own (confirmed):

- **Second field.** "Show values only from second field" sends the same step as showing both fields; the client drops the first text.
- **Sort by second field.** The client swaps the fields: key 9 is the second field, keys 11 and 12 the first.
- **Related values only.** No `13` step: the client runs a join step (§5) from the current record, downloads the related records and builds the list itself. A record without related records gets an empty list.
- **Custom values.** Nothing is sent: the values are in the file's schema, which the client already has.

Reply (confirmed): node `[3].[1]` holding key 0, the rows, and key 255 (`ff`), the row count as a u64; then u32 length and 19 zero octets as for finds.

```
80 20 01 80 06 00 d0 <rows> 05 ff 00 00 00 00 00 00 00 08 40 40
```

Each row:

```
key   the record id: u8 octet count, then one component (`02 01 02` = record 2)
key   the first field's index key, written the same way (`0c 0b 01 12 0f …` = text "apple")
u32   length, then the first field's text in UTF-8
[u32  length, then the second field's text in UTF-8: only with a second field]
```

- One row per key of the field's value index (§3, sub-index `[0]`), in key order, so the list is sorted as the index sorts: `apple` and `Apple` give one row, `Éclair` sorts with E, numbers in numeric order, values that do not convert (`fe ff`) last. Empty values give no row. (confirmed)
- The row's record is the lowest record id under the key; its texts are that record's. With two fields, the rows are still one per key of the first field: `Fruit` gives one row with the name of the first fruit record. (confirmed)
- A text field gives one row per line: the value `Multi¶Line` gives the rows `Line` and `Multi`, each with the line as text; the second field's text is the whole value, returns included. (confirmed)
- Numbers come as stored (`12,000`, `1e3`, `0,5`), dates in the file's date format (the stored `5/11/1930` comes as `05/11/1930`); a date that does not convert comes as stored. (confirmed for one-field lists; times, timestamps and dates as second field to verify)
- Rows of more than 1000 octets go to a node `[3].[1].[0]`: key 0 their length as a u32, keys 1, 2, … 1000-octet parts, the last one shorter; key 255 stays in `[3].[1]` (a list of 4 000 values: 115 873 octets in 116 parts). (confirmed)

Not captured: lists from a field of another file, from a repeating field, or from an unstored calculation, and what key 10 changes.

**Extra TCP connection.** Live, FileMaker Pro 26 opened a second TCP connection to send one of two value-list programs it needed at the same moment, while the first was still waiting for its reply (seen twice). On that connection its first request was the `Perform` itself, quoting the session's connection id: no `_is_a`, no `Connect`, no `Reconnect`; GIOP request ids start again at 2. When the reply came it closed that connection with a GIOP `CloseConnection`. (confirmed) The host must serve such a request with the session of that connection id (its logins and open files), and the end of the extra connection must not end the session. FileMaker Server does; basecraft-server does too since 2026-12-04 (before, it answered "not logged in" and the client sent the program again on its first connection). (confirmed)

## 9. basecraft-server

`crates/server/src/find.rs` runs find, projection and join steps over the file's indexes. A sub-index the file lacks is computed from the records with BaseCraft's index keys and kept until the file changes; FileMaker Server writes such indexes into the file, basecraft-server keeps them in memory.

An unstored calculation is evaluated per record with BaseCraft's formula engine (`calc.rs`, the same as for stored calculations, [schema.md](schema.md) §4.1), and its index is computed from the results. Kind 9 patterns are matched against the record values read in the file's date order.

Summary steps read the field's definition in the file and its values over the found set; the numbers are computed with BaseCraft's decimal arithmetic (`cal02`), which gives FileMaker Server's digits, standard deviations included. Running totals stop at the current record in record-id order (the order of an unsorted found set).

Joins with `≠`, `<`, `≤`, `>` and `≥` compare index keys (which sort as the values do) and scan the target index; `×` matches every record. Pairs on the same target field must hold for one key of that field, so `≥` and `≤` pairs make a range: FileMaker Pro 26 shows the same type-ahead portal rows on a local file.

Value-list steps read the field's values (the stored ones, or an unstored calculation's results), compute their index keys with BaseCraft's index code, keep the lowest record per key and write the rows as in §8.

Fields the account has no access to match nothing, give no value list row and no summary ([security.md](../admin/security.md) §2.12).

Not done: unstored calculations that read related fields, globals or summaries (they read as empty), kind 9 on timestamp fields, time and timestamp fields without an index, weighted averages, sub-totaled fractions and restarted running totals (computed as plain ones), and opcodes not seen.

## 10. Replay against FileMaker Server's replies

The captured programs were replayed against basecraft-server on a copy of the hosted file taken before the session, with the session's other commands (uploads, `UPDATE_TABLE`, locks) run in order between them, so that each program meets the file in the state FileMaker Server had:

| Programs | Identical | Different |
|---|---|---|
| 87 (finds, portals, related finds, constrain, omit, Find Matching, finds on stored and unstored calculations, date patterns, `2a`/`2b` structure steps) | 87 | 0 |
| 35 (second session: summaries of every kind over all records and over found sets, finds, `2b` structure steps) | 35 | 0 |
| 22 (third session: value lists from one field, two fields, sorted by the second, numbers, dates, multi-line text, 4 000 values; joins for related values; `2b` steps) | 22 | 0 |

Earlier replays on the copy taken after the session differed on the `2a` and `2b` steps: they read counters that later uploads had moved on, not a fault of the steps.

The replay test (`replay_captured_queries`, run with `BASECRAFT_SERVER_REPLAY`) keeps the captures out of the repository.
