# Persistent client cache (NET-16)

FileMaker Pro keeps what it downloads from a hosted file on disk, between sessions, and checks it against the host when it opens the file again. This page says what the client sends and what the host answers.

Sources: protocol captures between FileMaker Pro 26 and FileMaker Server 26 (2026-12-09, file `BCTest.fmp12`), FileMaker Pro 26 against basecraft-server, and the public Claris documentation ("Changing general settings" in FileMaker Pro Help).

Tags:
- **(confirmed)**: seen in a capture or a live test.
- **(to verify)**: an inference that still needs a live check.

The encoding of streams, keys and modification counts is the one of [commands.md](commands.md) and [schema.md](schema.md).

## 1. The cache on the client

1. **Where.** On Windows, under `%LOCALAPPDATA%\Temp\FileMaker\DBCache\`: one folder per host (a 32-digit hexadecimal name), and in it one file `FMS_<32 hex digits>.fch` per hosted file. The `.fch` file is itself in the `.fmp12` format (it starts with the same header). (confirmed)
2. **Names.** The folder changes with the host address the user typed (the same hosted file reached as `127.0.0.2` and as `127.0.0.3` has two folders). The file name stays the same for the same hosted file under both addresses, and changes when the host presents a different file identity (§4). Both names are recomputed, not random: a deleted cache comes back under the same names. How they are computed is (to verify); they are not a plain MD5, SHA-1 or SHA-256 of the host, the file name or the `fmnet:` path. (confirmed)
3. **Lifetime.** A cache written six days earlier was used again, after FileMaker Pro had quit many times and FileMaker Server had restarted. (confirmed)
4. **Clearing.** The public documentation describes a *Delete cached temporary files* button in FileMaker Pro's general settings (French UI: « Supprimer les fichiers temporaires du cache »). The files are also deleted by FileMaker Pro as needed.
5. **What it holds.** The structure and the records: a session opened on a warm cache downloaded no record at all, not even for the records it showed (§2). (confirmed)

## 2. Opening, cold and warm

| Step | Cold (no cache for this file) | Warm (cache present and accepted) |
|---|---|---|
| 1 | `0x4E` OPEN_FILE | `0x4E` OPEN_FILE |
| 2 | `0x5A` of node `[2]`, **before** login | `0x3F` REQUEST_NOTIFICATION |
| 3 | `0x3F` | `0x5A [23].[1].[1]`, **before** login |
| 4 | `0x50` LOGIN | `0x50` LOGIN |
| 5 | `0x5A [23].[1].[1]`, `[23].[1].[5].[2]`, `[3]`, `[33]`, `[64]`, `[17].[1]`, `[6].[1]`, `[23].[3].[1]`, … the whole structure, then `[129].[3]`, `[129].[5].[1]` and the other tables | `0x59` COMPARE_MOD_COUNTS |
| 6 | `0x56` found set, `0x5C` record lists, then `0x5A [T].[5].[R]` for each record shown | only the entries listed in the `0x59` reply, plus a few small nodes (`[32].[1]`, `[2].[24]`, `[129].[13]`); then `0x56` for the found set |

(confirmed) The choice between the two is made right after `OPEN_FILE`, before anything else is downloaded.

## 3. `0x59` COMPARE_MOD_COUNTS

The layout of the request and of the reply is in [schema.md](schema.md) §3. With a warm cache it is the first command after `LOGIN`. What it covers (confirmed):

1. **Request.** One stream holding, for each node the client has cached:
   - at a catalogue node `[P]`, value 1: the client's copy of the modification count of `[P].[1]`;
   - at `[P].[5]`, value *i*: the count of item `[P].[5].[i]` (fields, layouts, scripts, table occurrences with long keys such as `d0 00 01`, …);
   - at a table's record node `[T].[5]`, value *R*: the modification count (key 252) of record *R* as the client has it. Records known only by id are listed as bare ids, without a count.

   In the capture the request held 386 to 450 octets of stream for a file with 2 tables and 5 records.
2. **Reply.** A stream with only what differs, then u32 length and 19 zero octets; `80 40` when nothing differs.
   - A catalogue node the file lacks (`[16]`, `[32]`) comes back with value 1 = 0.
   - **A record changed since the cache was written** comes back at `[T].[5]` with value *R* = `01 01` (length 1, value 1), not with the host's count: the client had count 6 for record 1, the host had 7, and the reply held 1. (confirmed) Whether FileMaker Pro reads this value or only the fact that the record is listed is (to verify).
3. **After the reply** the client downloads what is listed (`0x5A [129].[5].[1]` for the changed record) and nothing else. With an empty reply it downloads no record. (confirmed)
4. **Refreshed entries are kept.** What a session downloads again goes into the cache: after the session that re-read record 1, the next open's reply listed only `[32]` (a node the file lacks, listed at every warm open). Whether a record the client itself edited and committed is also current in the cache at the next open is (to verify).

## 4. File identity

- The `OPEN_FILE` reply ends with a u64 ([commands.md](commands.md) `0x4E`, item 10). On FileMaker Server, `BCTest.fmp12` had the same u64 on every connection, in captures six days apart with server restarts between them, and each of the other ten hosted files had its own value. The u32 `open_value` above it changed between those captures, and the cache was used across that change. (confirmed)
- The cache file name follows this identity: against basecraft-server, which draws a new u64 at each start, every start gave a new `FMS_….fch` file for the same hosted file, while two opens within one run used the same file name. (confirmed)
- The `OPEN_FILE` request has room for a u64 at its bottom (inside the "12 zero octets"). FileMaker Pro sent zeros in every capture, warm or cold. (to verify: whether the client ever sends its cached identity there)

## 5. basecraft-server today

Seen on 2026-12-25, FileMaker Pro 26 uses the cache it wrote against basecraft-server, for the same or for another account: at an opening within one server run, and when it opens the file again after a lost connection. After a restart of the server it did not. (confirmed)

Earlier runs had shown no use at all: even the second open within one server run downloaded `[2]` before login and the whole structure again, while reusing the same cache file. So a stable u64 is needed but not enough. Possible causes, to check one at a time (to verify):
- the u64 may have to match something the client can recompute from the cached file (for example from node `[2]`);
- FileMaker Server writes host information into the file's `[2]` node (the server version among the versions that opened the file, and time stamps), which basecraft-server does not;
- the reply to `0x59` for records (§3.2) differs: basecraft-server sends the host's count, FileMaker Server sent 1.

## 6. What basecraft-server needs

1. A u64 identity per hosted file that does not change across restarts and changes when the file is replaced by another one (§4).
2. Whatever else makes FileMaker Pro accept its cache (§5), found by trying the causes of §5 with FileMaker Pro.
3. `0x59` answered as in §3: catalogue counts, missing nodes as 0, changed records listed (with value 1 like FileMaker Server, once §3.2 is settled).

basecraft-server does 1 (the u64 is derived from the file name and `[2]` key 254, so it stays across restarts and differs for another file) and 3 (a changed record the host has comes back with value 1; one the host lacks with 0). 2 is still open.

**One cache for all accounts.** basecraft-server leaves values out of the records it sends to some accounts ([security.md](../admin/security.md) §2.12) with the record's own modification count. FileMaker Pro keeps one cache for all accounts: after `lim`, Admin saw the hidden fields empty, in another FileMaker Pro process too, `0x59` finding the counts equal. (confirmed) The client lists the records it has by id alone there, and uses those the reply does not name. So, in a file that has an active account without [Full Access], `0x59` lists every cached record as changed; the client downloads them again. (confirmed) Limit: when the last limited account is deleted or made inactive, records cached under it can still be shown with empty fields until they change.
