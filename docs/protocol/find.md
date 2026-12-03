# Finds on the host: the `QUERY` program

FileMaker Pro does not send a find request as the user typed it. It compiles every request into a small **query program**: index keys, key ranges and text patterns, and sends it with `0x56` QUERY. The host runs the program over the file's indexes and answers with record-id sets. The client then does the rest (union of requests, omit, extend, sort, the 401 "no records" message).

Observed between FileMaker Pro 26.0.1 and FileMaker Server 26.0.3 on a test file (tables Contacts and Orders, five records each), with finds typed in Find mode, run by `Perform Find`, `Constrain Found Set` and `Extend Found Set` script steps, and by "Find Matching Records". basecraft-server answers 76 of the 81 captured programs octet for octet like FileMaker Server (§7).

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
| `0b` | **projection**: carries the records of the source set to the next step | a find on a related field (confirmed) |
| `0c` | **join**: the records of the table whose target field matches the source's keys | portals, related finds (confirmed) |
| `2b` | allocation of new catalogue ids, not a find | when a script is created (confirmed; not decoded) |
| others | combine and invert record sets, sort, summaries, lookups, value lists | (to verify) |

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
| Sort, Show All, Show Omitted | nothing (all records come from `[T].[13]`) | client side (confirmed) |
| Find on a related field | find on the related table, projection, join back to the layout's table | the join result (`[3].[5]`) is the found set (confirmed) |

## 3. Indexes

A field's index is the node `[T].[1].[F]`: sub-index `[0]` holds whole values, `[1]` words, then one node per key holding the record-id set. Keys are BaseCraft's index keys: `01` + collation weights for text, the number and date keys for numbers and dates, `01` alone for empty values, `fe ff` for values that do not convert. (confirmed)

- FileMaker Server builds an index the first time a find needs it, and stores it in the file. (confirmed: fields indexed "automatically" had an index after the session.)
- A stored calculation has its own index; an unstored calculation has none: the host evaluates it. (confirmed)
- Dates are converted with the file's date format (month first in the test file); a value that does not convert is listed under `fe ff`. (confirmed)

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
| 9 | a date or time pattern with free components | `*/11/*` (to verify: layout) |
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
                     3 any characters (*), 4, 5, 6 (to verify)
then for each text element: u8 quoted (1 for a text in quotes),
     text: length, SCSU octets XOR 5A, u8 style (0)
```

The text length is one octet below `80`; two octets (`80`–`bf`, 14 bits), `c2` + u16 or `c4` + u32 for longer texts (to verify: only one-octet lengths seen).

A record matches when one word (scope 0) or the whole value (scope 1, 2) matches the whole pattern, letters compared as the index compares them (case and accents by the field's index language). (confirmed by results)

Examples: `==Helsinki` = text `Helsinki`, scope 2; `H*i` = text `H`, any, text `i`; `Lond@es` = `Lond`, one, `es`; `"otter"` = quoted `otter`, any (no record: quotes do not reach inside a word); `Item#` = `Item`, digit. (confirmed)

## 5. Join step

- Key 3 names a node whose value 1 is the predicate: per pair, u8 comparison (0 = equal), key of the target field (in the step's table), key of the source field. (confirmed for `=`)
- For a portal the source is `[2].[1]` with the keys of the current record: `[2].[1].[1].[source field]` holds the index keys as key-only values. (confirmed)
- After a projection the source is the projected set: the host takes the source field's keys of those records. (confirmed by results)
- The result is every record of the table whose target field has one of the keys, in the value index. (confirmed)

## 6. basecraft-server

`crates/server/src/find.rs` runs find, projection and join steps over the file's indexes. A sub-index the file lacks is computed from the records with BaseCraft's index keys and kept until the file changes; FileMaker Server writes such indexes into the file, basecraft-server keeps them in memory.

Not done: date patterns with free components (kind 9), unstored calculations (the host has to evaluate them; basecraft-server does not evaluate calculations yet), comparisons other than `=` in joins, time and timestamp fields without an index, the `2b` allocation step, and opcodes not seen.

## 7. Replay against FileMaker Server's replies

The captured programs were replayed against basecraft-server on copies of the hosted file taken before and after the session (same data):

| Programs | Identical | Different |
|---|---|---|
| 87 (finds, portals, related finds, constrain, omit, Find Matching) | 80 | 7: four `2b` allocations, two finds on an unstored calculation, one kind 9 date pattern |

The replay test (`replay_captured_queries`, run with `BASECRAFT_SERVER_REPLAY`) keeps the captures out of the repository.
