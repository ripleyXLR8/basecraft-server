# Containers on a hosted file

What FileMaker Pro 26 and FileMaker Server 26 exchange when a user inserts, views, exports, replaces and deletes container data (pictures, PDF, any file) in a hosted file: data stored inside the file, and data stored outside it (open and secure external storage).

Observed between FileMaker Pro 26.0.1 and FileMaker Server 26.0.3 on two test files. The first (table Contacts) has with three container fields: `Pic` (inside the file), `PicOpen` (open storage, folder `"Contacts/PicOpen/"`) and `PicSec` (secure storage, fewer folders). Inserted: a 383-octet PNG, a 386-octet PDF, a 200 KB PNG and a 3 MB file of random octets, with Insert File, then exported with Export Field Contents. A copy of the hosted file and its external folder was taken from the server afterwards. The second (table Media, fields `Pic` and `Doc` inside the file) received generated files of 54 KB (PNG), 1 KB (PDF), 3.2 MB (PDF), 5.9 MB (PNG) and 12 MB (random octets), exported again with Export Field Contents.

Tags: **(confirmed)** seen in the captures and consistent across them; **(to verify)** fits the bytes, needs a targeted capture.

Conventions as in [commands.md](commands.md): keys `[129].[31]`, stacks from the top, texts SCSU XOR `0x5A`. A *stream* is the tree encoding of commands.md. `DONE` is the 23-octet error-information block and its trailing octet (20 zeros, `ff ff`, `00`).

## 1. Where container data lives

A container field's value in a record is a text: the store id in hexadecimal followed by U+E000 (`01`, `0A`…), in the field's own sub-node `[T].[5].[R].[F]` (key 1). (confirmed)

The data itself is in the table's **container store** `[T].[31]`, one item per distinct content (confirmed):

| Key | Content |
|---|---|
| `[T].[31].[1]` key 0 | last id given (a length-prefixed integer); ids are not reused |
| `[T].[31].[1]` key 4 | number of items (u32) |
| `[T].[31].[1].[7]` | one empty value per item id |
| `[T].[31].[1].[8].[md5]` | per item, a node named by the item's key 4, holding its id: the index used to find a content already stored |
| `[T].[31].[5].[id]` key 2 | directory: u16 stream count, then per stream its 4-octet tag and u32 length |
| key 4 | MD5 over the streams (tag and octets, in tag order) |
| key 18 | use count (u32) |
| key 216 | a 16-octet id |
| long keys | the streams: `FNAM` (kind and file name), `FILE`, `PNGf`, `JPEG`… (the data), `SIZE`, `DPI_` |
| `[T].[31].[5].[id].[tag]` | a stream past 1000 octets: key 0 its size (u32), keys 1, 2… slices of 1000 octets |

The same layout is described, for files on disk, in BaseCraft's format notes; the host writes exactly that.

## 2. Insert: `UPLOAD_BINARY` `0x58`

After the user picks a file, the client sends one `0x58` per container, before it uploads the record (confirmed):

| From the top | Content |
|---|---|
| 16 octets | zero in every capture |
| text | open storage: the folder the field's calculation gives (`Contacts/PicOpen/`); empty otherwise |
| key | the field id (`[12]`) |
| key | the table (`[129]`) |
| u8 | `00` |
| `ff ff`, 16 zeros, u32 length | the error-information block over the stream |
| stream | the container as the client built it: `80`, key 2 (directory), key 4 (MD5), the data stream, `FNAM`, `40` |

- The data stream is inline under 1000 octets (`1f 04 'FILE' u16 length data`), sliced past it (`38 04 'FILE'`, a node with key 0 = size and keys 1… = slices). A 200 KB picture came in one `0x58` of 204 724 octets. (confirmed)
- For an external field the client sends the data in the same way; the host decides where it goes from the field's definition. (confirmed)
- The 3 MB file did not travel on port 5003: see §6. (confirmed)

Reply: `DONE`, u32 0, the new id as a key (`01 01 02` = `[1]`), u16 error 0. (confirmed)

What the host stores (confirmed by the file after the session):
- **inside the file:** the streams as sent, key 18 = 1, key 216, the header and index of §1 updated;
- **open storage:** the data goes to `<hosting folder>/<base directory>/<folder>/<file name>`; the item keeps `FNAM`, `REMO` (8 zero octets, the folder, `00`) and the data tag with its letters' case swapped (`FILE` → `file`, `PNGf` → `pngF`) holding u64 little-endian size, the file's MD5, the file name and `00`. Key 4 is the MD5 the item would have inside the file (the swapped stream counts as the data);
- **secure storage:** the data is encrypted (AES with a random key kept in the item's `ENCR` stream) and goes to `Secure/…/<4 hex>_<table id>` under the base directory; `REMO` = flags (1, + 8 for fewer folders) and 7 zeros; the swapped data tag holds the size, the MD5 of the encrypted file and `_<table id>`.

Folders seen on FileMaker Server 26 (confirmed):

```
Databases/RC_Data_FMS/BCSchema/            hosting folder of BCSchema.fmp12
  BCSchema/                                base directory "BCSchema/" ([38].[5].[0] key 16)
    Contacts/PicOpen/pic.png               open storage, file name as inserted
    Secure/1/C2C5E03FE8FBE884122BEB9D45A5/547F_129   secure storage, fewer folders
```

**The same content again.** Inserting a file whose item MD5 is already in the index: the reply names the existing id with error **4102**, and the host adds 1 to its use count. No new item. (confirmed)

**A second, different file with the same name in an open-storage folder** is stored as `<name>_1.<extension>` (`a12.txt` → `a12_1.txt`): `FNAM` keeps the name as inserted, the swapped data stream (`file`) holds the name on disk. (confirmed; `_2` for a third one is to verify)

Then the client fetches the item it just stored, without the data, with `DOWNLOAD_LIST` kind 1 (§3), uploads the record whose field now holds the reference (`UPLOAD_LIST_TO_TEMP`, `COMMIT_RECORDS`, commands.md §2). Nothing else changes in the commit. (confirmed)

## 3. `DOWNLOAD_LIST` `0x5C` kind 1

The u8 on top of `0x5C` is a kind: 0 for a list of record ids (commands.md §5), **1** for a list of value keys of one node. (confirmed)

Request, from the top: u8 1, key of the item (`[129].[31].[5].[1]`), u8 0, error-information block, u32 length, a stream of empty values naming the keys wanted: `00 02` (key 2), `00 04`, `00 12` (key 18), then `18 04 <tag>` for about forty stream tags (`FNAM`, `REMO`, `ENCR`, `SIZE`, `DPI_`, `file`, `pngF`, `jpeg`…, but not the data tags `FILE`, `PNGf`…), and `00 f1`.

Reply: `80`, the values of the node whose keys are listed, `40`, u32 length, 21 zero octets. The data stream is not sent. (confirmed)

## 4. View and export: reading the data

**Inside the file.** The client reads the data stream by its key, the tag as the last component: `DOWNLOAD_WITH_LOCK` `0x5A` of `[129].[31].[5].[1].[FILE]` (confirmed).
- An inline stream comes back as a value: `DONE`, the octets, u16 length, u8 1, u16 0. (confirmed)
- A sliced stream comes back as a node. When it does not fit `reply_capacity`, the host sends it in pieces (confirmed, 3 MB in three replies of about 1 MB):
  - each reply is a stream piece, u32 length, an 18-octet **position**, 3 zero octets, u8 2, u16 0; the pieces end between entries;
  - the client sends the same request again with the position in its error-information block (4 zero octets, then the 18 octets, in place of 16 zeros and `ff ff`);
  - the last reply has a zero position.
  - FileMaker Server sent the **same** position in every piece of one download (two 8-octet halves that look like page numbers and offsets, then `00 01`), and the client repeated the same command header (transaction id included): the host keeps the progress itself. (confirmed, 12 MB in 12 pieces) basecraft-server keeps the stream of the first piece until the last one is sent, so a change committed meanwhile does not mix into it; a download not continued for a fifth of the idle time-out (30 s) is dropped, and a later piece is read from the file as it is then.
  - The client does not accept every position: with the offset in the first half and zeros in the second, FileMaker Pro 26 stopped after the first piece and the export failed silently; with the offset in both halves it read all pieces (3.2, 5.9 and 12 MB exported byte-identical from basecraft-server). (confirmed; which check the client makes is to verify)

**Outside the file.** Before export the client sends `VERIFY_CONTAINER` `0x61`, request from the top: u8 0, the item id, the table key; reply u16: **0** for an item kept outside the file, **5** for one inside. (confirmed for these two cases; a missing file: to verify)

It then reads the file with `DOWNLOAD_FILE` `0x5F` (confirmed for files of a few hundred octets):

| From the top | Content |
|---|---|
| u32 | largest reply: `00 0f ff fa` |
| u32 | 0 |
| u64 | 0, read as the offset (to verify with a larger file) |
| text | the folder under the base directory, each component followed by U+E000 (`Contacts`, U+E000, `PicOpen`, U+E000) |
| text | the file name (`pic.png`; `547F_129` for secure storage) |
| text | the MD5 in hexadecimal (of the file as stored: encrypted for secure storage) |
| key | the table |
| key | the item id |

Reply: the file's octets as stored (encrypted for secure storage: the client decrypts with the key it read in `ENCR`), u32 length, u16 0. (confirmed)

**Thumbnails and streaming.** In these sessions FileMaker Pro never sent `DOWNLOAD_THUMBNAIL` `0x60`, `GET_CONTAINER_URL` `0x62` nor `TRANSFER_CONTAINER` `0x63`, and nothing went to the `/Streaming` paths of the HTTP port: it drew pictures and file icons from the data it read. When the host uses them (interactive containers, audio and video, large pictures shown small) is (to verify).

## 5. Replace, clear and delete: use counts

`ADJUST_REFCOUNT` `0x57`, request from the top: i32 change (`00 00 00 01`, `ff ff ff ff`), the item key `[129].[31].[5].[id]`. Reply: the new use count, u32. (confirmed)

The client keeps the use counts; the host applies the changes it is sent and, when a count reaches 0, removes the item (its node, its id in `[1].[7]`, its index node in `[1].[8]`; the header's last id, key 0, stays). (confirmed on the file copied afterwards)

**Replace** (Insert File over a value, in the same session as the first insert or in a later one; inside the file, open and secure storage alike; confirmed): `0x61` on the old item, `0x57` +1 on it (→ 2), `0x58` of the new content, `0x5C` kind 1, `0x57` −1 on the old item (→ 1); then at the record commit one more `0x57` −1 on each replaced item (→ 0), `0x0E` and `0x46`. When several fields are replaced before one commit, each gets its +1/−1 pair as it is replaced and the second −1s all come just before `0x0E`.

**Clear** (confirmed for Set Field with `""`, and for the Delete key on a selected container field, the shortcut of Edit › Clear; the menu item itself was not captured separately):
- Set Field: nothing until the commit, then `0x57` −1 on the old item (→ 0), `0x0E` with the record without the field's sub-node `[T].[5].[R].[F]`, and `0x46`.
- Delete key: selecting the field sends `0x61` and `0x57` +1 (→ 2), and `0x61` again; the commit sends `0x57` −1 twice (→ 1, → 0), then `0x0E` and `0x46` as above.

**Delete a record** (confirmed): `0x3C` on the record, one `0x57` −1 per container value of the record (→ 0), then `0x46` (key R = 3). A record without containers: only `0x3C` and `0x46`.

**One or two −1 on replace.** In one capture on another file (a replace in a later session, inside the file) the client sent only the first −1: FileMaker Server then left the item in the store with a use count of 1 and no record using it. The later captures (three storage kinds, same and later session) all had both. The host does not need to know which: it applies what it is sent. (confirmed)

**Files outside the database.** When the use count of an item in open or secure storage reaches 0, FileMaker Server deletes its file at once (replace, clear and record delete alike), and for secure storage the folders left empty (`Secure/F/E1C0…/`). (confirmed in the host's `RC_Data_FMS` folder between the steps)

The record commit lists a changed container field under its own sub-node `[T].[5].[R].[F]` (the new reference at key 1), not as a field id in `[T].[5].[R]` as for other fields. (confirmed)

## 6. Large data over HTTPS

Container data above about 1 MB does not travel on port 5003 when it is inserted (confirmed for 3 MB, 3.2 MB, 5.9 MB and 12 MB files; 200 KB and 54 KB went on port 5003). The client uploads the file to the host's HTTPS port first, then sends a short `0x58` that names it. Reading it back is not affected: export and display use `0x5A` pieces on port 5003 (§4), 12 MB in twelve replies of about 1 MB.

The port comes from the server identification block of `Connect` (`port=443;ssl=true`, interfaces.md §2). The client accepted a self-signed certificate on that port. (confirmed)

**Session key.** Every request carries `X-FMS-Session-Key`: the decimal value of the connection id (high 32 bits) and the session id of the command headers (low 32 bits). (confirmed)

**Requests**, once per session for the first two, then one upload per file, each on a new TLS connection (confirmed):

1. `GET /fmws` with `X-FMS-Command: getfilelist`, `X-FMS-File-Types: 3`, `Accept: application/json`. Reply `200`, `X-FMS-Result: 0`, a JSON object `{"data": [...], "result": 0}`; each entry has `AcceptEARPassword`, `AcceptEncrypted`, `AcceptUnencrypted`, `DenyGuestAndAutoLogin`, `RequiresDBPasswords`, `SupportSubfolder`, `displayPath` and `uri`: first the database folder (`"Databases/"`, `"MainDB/"`, `SupportSubfolder` true), then one entry per hosted file (`"Databases/BCCont.fmp12"`, `"MainDB/BCCont.fmp12"`).
2. `GET /fmws/MainDB/<file name>` with `X-FMS-Command: getdatabaseuploadinfo` and `X-FMS-Create-Folder: 1`. Reply `200`, `X-FMS-Result: 0`, `X-FMS-Error:` (empty), and
   ```
   {"data": {"db-upload-uri": "MainDB/UploadTemp_FMS/<session key>/",
             "rc-upload-uri": "MainDB/UploadTemp_FMS/<session key>/RC_Data_FMS/<file name without extension>/"},
    "result": 0}
   ```
3. `PUT /fmws/<rc-upload-uri><name of the inserted file>` with `X-FMS-Command: upload`, `X-FMS-Rename: FILE` (the tag of the stream the file is), `X-FMS-Append-Checksum: false`, `Content-Type: application/octet-stream`, `Content-Length` and `Expect: 100-continue`. The host answers `100 Continue`, reads the body, then `200` with `X-FMS-Result: 0` and an empty body.

On FileMaker Server the file lands in `Databases/UploadTemp_FMS/<session key>/RC_Data_FMS/<file>/` under the name `X-FMS-Rename` gives (`FILE`), not the name in the URI, and is moved away by the `0x58` that names it (the empty folders stay). (confirmed)

**Uploads never named.** A file uploaded by a session that ends before its `0x58` stays in `UploadTemp_FMS/<session key>/` after the session and the file are closed; FileMaker Server removes the whole `UploadTemp_FMS` folder when it starts. (confirmed)

**The `0x58` that follows** has the stack of §2. Its stream (confirmed):

```
80
  key 2    directory: 2 streams, FILE of length 0, FNAM
  key 4    MD5 over the streams as sent (FILE empty)
  [32] 80
    18 04 'FILE'            the stream whose data was uploaded (an empty value named by its tag)
    key 130                 text: the rc-upload-uri folder
  40
  18 04 'FILE'              empty data stream
  FNAM                      kind and name; the name is the uploaded file's
40
```

The host takes the uploaded file `<folder>FILE` (the tag listed in `[32]`) as the `FILE` stream, stores the item as in §2 (sliced, inside the file here) and **recomputes key 4** over the real data: the item in the file afterwards has the MD5 of `FILE` + data + `FNAM`, not the one the client sent. The reply is the usual one (new id, error 0). (confirmed on the hosted file copied afterwards)

**Thumbnails and streaming.** Neither these sessions nor the earlier ones sent `DOWNLOAD_THUMBNAIL` `0x60`, `GET_CONTAINER_URL` `0x62` or `TRANSFER_CONTAINER` `0x63`, even for a 1400 × 1400 picture of 5.9 MB shown in a 260 × 200 field: the client reads the whole picture and scales it itself. Nor in list and table view, after closing and reopening the file, with two 5.9 MB pictures in a 260 × 200 field. (confirmed) When a host uses them (interactive containers, audio and video, web clients) is (to verify).

## 7. basecraft-server

`crates/server/src/containers.rs` (`Store::upload_binary`, `adjust_refcount`, `container_kind`, `read_external`, `select`), `perform.rs` (`0x58`, `0x57`, `0x61`, `0x5F`, `0x5C` kind 1, pieces of `0x5A`) and `http.rs` (the HTTPS port of §6).

- Items are written as in §1, with BaseCraft's `fmp12::containers` for the secure-storage key, encryption and folder, and for the MD5.
- External data goes to `RC_Data_FMS/<file name>/<base directory>/` next to the hosted file, as on FileMaker Server; the first base directory of the file serves every field. A different file with a name already used in an open-storage folder gets `_1`, `_2`… before its extension.
- `ADJUST_REFCOUNT` at 0 removes the item and its file outside the database, and the secure-storage folders left empty (§5). Clearing, replacing and deleting records need nothing else: the commit replaces the record as uploaded.
- The HTTPS port (443 by default, `--https-port`, announced in `Connect`) serves the three requests of §6 for live sessions only (session key checked against the live connection ids and the address each was opened from, uploads only into the session's own folder) and stores uploads in `UploadTemp_FMS/` of the database folder, under the `X-FMS-Rename` name, with the 5003 certificate or a self-signed one. `0x58` reads the named upload, stores it and deletes it.
- Uploads never named are removed when their session ends (a session whose connection was lost ends when it can no longer resume), and the whole `UploadTemp_FMS` folder when the server starts. FileMaker Server only does the latter; removing them earlier frees the space sooner and no later request can use them.
- Not done: thumbnails, streaming URLs, interactive containers, base directories other than the first.
