# Containers on a hosted file

What FileMaker Pro 26 and FileMaker Server 26 exchange when a user inserts, views, exports, replaces and deletes container data (pictures, PDF, any file) in a hosted file: data stored inside the file, and data stored outside it (open and secure external storage).

Observed between FileMaker Pro 26.0.1 and FileMaker Server 26.0.3 on a test file (table Contacts) with three container fields: `Pic` (inside the file), `PicOpen` (open storage, folder `"Contacts/PicOpen/"`) and `PicSec` (secure storage, fewer folders). Inserted: a 383-octet PNG, a 386-octet PDF, a 200 KB PNG and a 3 MB file of random octets, with Insert File, then exported with Export Field Contents. A copy of the hosted file and its external folder was taken from the server afterwards.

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
| 14 octets | zero in every capture |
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

**Which file name for a second, different file with the same name in an open-storage folder:** not seen. (to verify)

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
  - The position's content is the host's own business: FileMaker Server's looks like page numbers and offsets. (confirmed for the mechanism; the meaning of its octets is not needed)

**Outside the file.** Before export the client sends `VERIFY_CONTAINER` `0x61`, request from the top: u8 0, the item id, the table key; reply u16: **0** for an item kept outside the file, **5** for one inside. (confirmed for these two cases; a missing file: to verify)

It then reads the file with `DOWNLOAD_FILE` `0x5F` (confirmed for files of a few hundred octets):

| From the top | Content |
|---|---|
| u32 | largest reply: `00 0f ff fa` |
| u32 | 0 |
| u64 | 0, read as the offset (to verify with a larger file) |
| text | the folder under the base directory, each component followed by U+E000 (`Contacts⁅E000⁆PicOpen⁅E000⁆`, `Secure⁅E000⁆1⁅E000⁆C2C5…⁅E000⁆`) |
| text | the file name (`pic.png`; `547F_129` for secure storage) |
| text | the MD5 in hexadecimal (of the file as stored: encrypted for secure storage) |
| key | the table |
| key | the item id |

Reply: the file's octets as stored (encrypted for secure storage: the client decrypts with the key it read in `ENCR`), u32 length, u16 0. (confirmed)

**Thumbnails and streaming.** In these sessions FileMaker Pro never sent `DOWNLOAD_THUMBNAIL` `0x60`, `GET_CONTAINER_URL` `0x62` nor `TRANSFER_CONTAINER` `0x63`, and nothing went to the `/Streaming` paths of the HTTP port: it drew pictures and file icons from the data it read. When the host uses them (interactive containers, audio and video, large pictures shown small) is (to verify).

## 5. Replace and delete: use counts

`ADJUST_REFCOUNT` `0x57`, request from the top: i32 change (`00 00 00 01`, `ff ff ff ff`), the item key `[129].[31].[5].[id]`. Reply: the new use count, u32. (confirmed)

Replacing a picture in record 1 (confirmed): `0x61` on the old item, `0x57` +1 on it (→ 2), `0x58` of the new content (→ new id), `0x5C` kind 1, then `0x57` −1 twice on the old item (→ 1, → 0), and the record commit. At 0 the item had left the store in the file copied afterwards: its node, its id in `[1].[7]` and its index node in `[1].[8]`. The header's last id (key 0) stayed. (confirmed)

Clearing a field without a new content: (to verify; the client is expected to send one `0x57` −1).

Whether FileMaker Server removes an external file whose item went to 0: (to verify).

## 6. Large data over HTTPS

The 3 MB file was not sent on port 5003 (confirmed):
1. The client sent, over HTTPS to the host's port 443, `GET /fmws` and `GET /fmws/MainDB/<file name>` (the first time only), then
   ```
   PUT /fmws/MainDB/UploadTemp_FMS/<session key>/RC_Data_FMS/BCSchema/blob.bin
   X-FMS-Command: upload
   X-FMS-Session-Key: <session key>
   X-FMS-Rename: FILE
   X-FMS-Append-Checksum: false
   Expect: 100-continue
   ```
   with the file as body. The session key is the connection id (high 32 bits) and the session id (low 32 bits) as a decimal number. Reply `200`, header `X-FMS-Result: 0`.
2. It then sent `0x58` with an empty `FILE` stream (`18 04 'FILE'`) and a node `[32]` holding `FILE` and, at key 130, the temporary folder `MainDB/UploadTemp_FMS/<session key>/RC_Data_FMS/BCSchema/`. The host moved the uploaded file into the item (sliced) or into external storage.

The port and protocol come from the server identification block of `Connect` (`port=443;ssl=true`). The certificate of port 443 was not checked by the client: a self-signed one was accepted (confirmed). The 1 MB threshold between the two paths is (to verify): 200 KB went on port 5003.

The content of the two `GET` replies (1 680 and 188 octets) is (to verify).

## 7. basecraft-server

`crates/server/src/containers.rs` (`Store::upload_binary`, `adjust_refcount`, `container_kind`, `read_external`, `select`) and `perform.rs` (`0x58`, `0x57`, `0x61`, `0x5F`, `0x5C` kind 1, pieces of `0x5A`).

- Items are written as in §1, with BaseCraft's `fmp12::containers` for the secure-storage key, encryption and folder, and for the MD5.
- External data goes to `RC_Data_FMS/<file name>/<base directory>/` next to the hosted file, as on FileMaker Server; the first base directory of the file serves every field.
- Not done: the HTTPS path of §6 (data above about 1 MB), thumbnails, streaming URLs, the removal of an external file no longer used, base directories other than the first.
