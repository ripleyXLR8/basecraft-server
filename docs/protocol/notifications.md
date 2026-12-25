# FileMaker hosting protocol: two clients, locks, notifications, reconnection

This page describes what happens between a host and **two** FileMaker Pro 26 clients working on the same hosted file: a record in use by the other client, how a client learns that the other one committed a change, and how a client resumes after losing its TCP connection.

Source: live sessions on December 3, 2026, between two FileMaker Pro 26.0.1 clients (on two machines) and FileMaker Server 26.0.3, then the same steps against basecraft-server. The file was a test file (table Contacts) and the accounts were test accounts.

Tags:
- **(confirmed)**: seen in the captures, the same in every instance.
- **(to verify)**: an interpretation that fits the bytes but still needs a targeted capture.

Conventions as in [commands.md](commands.md): stacks are listed from the top; `text` is SCSU, XOR-ed with `0x5A`, under a big-endian u32 octet count; `key` is a tree key.

## 1. Record in use

Client A starts editing record 1 (its first keystroke sends `LOCK` `0x3C` on `[129].[5].[1]`). Client B then types in the same record and sends the same `LOCK`.

**Reply to B** (confirmed), from the top:

| # | Item | Example |
|---|---|---|
| 1 | u16 FileMaker error **8003** (lock conflict) | `1f 43` |
| 2 | `text` the holder, as `<user name> (<account>)` | `tester (Admin)` |
| 3 | u8 | `00` |

On the wire, bottom first: `00` · the text octets · u32 length · `1f 43`.

- The user name is the client's own user name, which the client sends in `LOGIN` (the first text below the u32 and u8 at the top of the `LOGIN` stack, commands.md `0x50`). A client with an empty user name gives ` (Admin)`. (confirmed)
- FileMaker Pro then shows its "*holder* is modifying this record. You must wait until *holder* is done to use the record." alert, with a **Send Message** button, and leaves the record unchanged. (confirmed)
- Nothing is sent to the holder: no `NOTIFY_CONFLICT` (`0xBD`) and no other host→client call appeared when B was refused. (confirmed for this case)
- When A commits, its record lock goes (commands.md §2). B's next keystroke gets the lock. (confirmed)
- The other direction (B holds, A is refused) gives the same reply with B's name. (confirmed)

## 2. How the other client learns of a change

### 2.1 Subscription

Right after `OPEN_FILE`, each client sends `REQUEST_NOTIFICATION` (`0x3F`) once for the file. (confirmed)

| # | Item (from the top) | Observed |
|---|---|---|
| 1 | i32 subscription id, chosen by the client | `ff ff ff fd` (−3) |
| 2 | u8 | the file id (6 and 7 in two sessions) (to verify) |
| 3 | u32 | 0 |
| 4 | u32 | 1 |
| 5 | u32 | `ff ff ff ff` |

Reply: u16 0. (confirmed)

No other `0x3F` was sent while browsing records, switching records or changing the found set. One subscription covers the whole file. (confirmed)

### 2.2 Delivery: `Notify` on the client's own connection

When another session commits, the host calls the client.
- The call travels on the **TCP connection the client opened**: GIOP 1.2 is used in both directions on it. The client's first request on each TCP connection carries the `BI_DIR_IIOP` service context (id 5). (confirmed)
- **Client on the server's own machine** (`127.0.0.1`): FileMaker Pro 26 sends no such context. Sent a `Notify` all the same, it does not answer, and closes the TCP connection at its next command; it then opens the file again by itself and loses the running script. (confirmed, seven runs)
- The host never opened a TCP connection of its own towards either client, although both advertise their address in `Connect`. This is why notifications also work through NAT. (confirmed)
- The first time, the host sends a `LocateRequest` for the object key; the client answers OBJECT_HERE. (confirmed)
- Then the host sends a `Notify` request (operation `Notify`, response expected, no service context), interfaces.md §1.3:
  - ulong: the client's connection id (the one `Connect` returned);
  - string: empty;
  - seq<octet>: the messages, §3.
- The host's request ids are **odd** (3 for the `LocateRequest`, then 5, 7, 9 …), as GIOP 1.2 requires for the side that accepted the connection. The client's are even. (confirmed)
- The client answers with a normal Reply whose body is a back-channel block (`FE 00` …). (confirmed)
- The committing session is never notified of its own change. (confirmed)
- Delay between the commit and the `Notify`: 0.08 to 0.9 s in six samples. Several messages produced in that window travel in one `Notify`. (confirmed) The host's coalescing delay is 250 ms (interfaces.md §3.5).
- The back channel of `Perform` and `Tickle` replies stayed `FE` (nothing pending) through the whole session: notifications of another session's changes do not use it. (confirmed) One exception: after `UPDATE_TABLE` computed a stored calculation, the client's own `UNLOCK` of `[T].[5]` came back with a `0x201` message in its back channel ([schema.md](schema.md) §4.1). (confirmed)

### 2.3 What the client does then

| Change by the other session | Messages | What the notified client then sends | Tag |
|---|---|---|---|
| Edit of the record on screen | one `0x201` | `DOWNLOAD_LIST` of the records shown (or `DOWNLOAD_WITH_LOCK` of the record), then `QUERY` for the found set; the window shows the new value | (confirmed) |
| New record | one `0x101` | nothing: the record count in the status toolbar goes up at once | (confirmed) |
| Deleted record | one `0x401` | nothing: the count goes down at once | (confirmed) |
| New field (Manage Database) | `2` per structure item replaced, then `3` for `[8]` | `DOWNLOAD_WITH_LOCK` of the changed structure | (confirmed) |

## 3. Message layout

The `Notify` data is a back-channel block with messages (interfaces.md §3.4):

```
FF 00
then per message:  u32 code · u16 length · data (length octets)
```

Each message's data, read forward, big-endian (confirmed):

| Offset | Size | Value | Meaning |
|---|---|---|---|
| 0 | 4 | 1 | the session id of the subscriber's `0x3F` header (to verify) |
| 4 | 4 | 0 | (to verify) |
| 8 | 4 | the code again | |
| 12 | 2 | 2 | (to verify) |
| 14 | 2 | length − 2 | |
| 16 | 4 | the subscription id from `0x3F` (−3) | |
| 20 | 2 | 4 | (to verify) |
| 22 | 1 + n | the key, **forward**: u8 total n, then per component u8 length and the path integer | the changed item |
| 23 + n | 2 | n + 1 | |

Codes (confirmed):

| Code | Change | Key |
|---|---|---|
| `0x101` | record created | `[T].[5].[R]` |
| `0x201` | record modified | `[T].[5].[R]` |
| `0x401` | record deleted | `[T].[5].[R]` |
| `0x002` | structure item replaced | the key that was locked, upgraded, uploaded with `UPLOAD_TO_HOST` and unlocked (`[3].[17]`, `[129].[3]`, `[4].[5].[1]` when a field was added) |
| `0x003` | structure edit finished | `[8]`, the lock the client holds while Manage Database is open, when it is released |

Example, record 1 of table `[129]` modified (test data):

```
FF 00
00 00 02 01  00 20
00 00 00 01  00 00 00 00  00 00 02 01  00 02  00 1e  ff ff ff fd  00 04
07 02 80 01 01 05 01 01  00 08
```

Adding one field sent `2` for `[3].[17]`, `2` for `[129].[3]`, `3` for `[8]`, `2` for `[4].[5].[1]` twice, `2` for `[129].[3]` and `3` for `[8]` again, in one `Notify`: the host does not remove repeated messages. The keys locked and uploaded at a value level (`[4].[1]`, uploads to `[4].[1].[0]`) were not announced. (confirmed)

`NOTIFY` (`0xC0`) and `NOTIFY_CONFLICT` (`0xBD`) frames were not seen: the notifications are the `Notify` operation described here. (confirmed for these sessions)

## 4. Idle

With both clients idle, each sent `Tickle` about every 60 s; the host answered `FE` + CPU load each time. (confirmed)

## 5. Lost TCP connection and resumption

The TCP connection between client B and the host was cut (a relay between them was stopped), then restored about 20 s later.
- B noticed nothing until the user typed in a field. B then opened a new TCP connection and sent its `Perform` (`LOCK`) **with its old connection id**: no `_is_a`, no `Connect`, no `Reconnect`. The first request carried the `BI_DIR_IIOP` service context. (confirmed)
- The host accepted it as the same logical connection: login, open file and subscription were still valid, the lock was granted. (confirmed)
- The locks B held when the TCP connection dropped were released: A obtained the record lock B had been holding, 21 s after the cut. (confirmed; whether the host waits before releasing is to verify)
- After a cut of more than 60 s, B's FileMaker Pro closed the hosted file by itself, without opening a new TCP connection. (confirmed)
- The `Reconnect` operation (interfaces.md §1.4) was not used. (confirmed for these sessions)

## 6. What basecraft-server does

- `LOCK` refused: the reply of §1, the holder named from the `LOGIN` user name and account.
- `REQUEST_NOTIFICATION`: records the subscription (file, subscription id, header session id).
- After a commit: one message per changed record (§3) to every other session subscribed to the file, delivered as in §2.2 after a 250 ms coalescing delay.
- A client that sent no `BI_DIR_IIOP` context gets no `Notify`: the messages wait for its next `Perform` or `Tickle` and go in the back channel of the reply. FileMaker Pro 26 then reads the changed record again, and an idle window shows it after its next `Tickle` (at most 60 s). (confirmed)
- After a LOGIN over another account, a `0x201` message on `[T].[5]` in the back channel of the reply, for each table where something was hidden from the account before. FileMaker Pro reads the records again; without it, it shows the hidden fields as empty. (confirmed)
- After a structure upload: a `2` message at the key's `UNLOCK`, then `3` for `[8]` when that lock goes.
- After `UPDATE_TABLE` computed a stored calculation: a `0x201` message on `[T].[5]` in the back channel of the `UNLOCK` of `[T].[5]`, and as a `Notify` to the other sessions.
- On TCP loss: locks and uncommitted uploads are dropped at once; the session (logins, subscription) is kept for the idle time-out (150 s). A request quoting that connection id on a new TCP connection resumes it, if it comes from the address the session was opened from. `Reconnect` resumes it too and answers TRUE, or FALSE for an unknown id. A request quoting the id of a session still live on another TCP connection is served with that session, without moving it (the extra connections of find.md §8); requests of one session are served one at a time.
- When that other TCP connection has been silent for more than half the idle time-out (75 s; a client sends something every 60 s), the host takes it as lost: the session moves to the new connection, which gets the notifications, and the old one is closed. If the old connection ends before that while the client has a newer one open, the locks and uploads stay; they go when that one ends too without having taken the session over.
- A record whose lock went with the TCP connection cannot be committed over someone else's work: `COMMIT_RECORDS` is refused with 8003 while another session holds a lock on it, and with 306 ("Record modification ID does not match") when its modification count (key 252) has changed since or the record is gone, until the session locks it again. (to verify: what FileMaker Server answers)
- Structure changes (`0x0D`, `0x5B`, `UPDATE_TABLE`, the `QUERY` insert step) are refused with 8003 while another session holds a lock on the item, and with 306 after this session lost its lock on `[8]` or on the item with its TCP connection, until it locks it again with `LOCK` or gives it up with `UNLOCK`. (to verify: what FileMaker Server answers)
- Sessions not resumed within the idle time-out are ended by a timer; they no longer count as connected clients.
- A back-channel block holds at most 32 KiB: a longer queue goes out as several `Notify` calls, in order, and what does not fit the reply of a `Perform` follows as `Notify`.
- A client that takes nothing of what it is sent for 30 s (interfaces.md §3.5) is disconnected; meanwhile it holds up no other session.

Checked with two FileMaker Pro 26 clients on basecraft-server: the record-in-use alert names the other user, and the other client's window shows the committed value and the new record count. The `Notify` octets matched FileMaker Server's for the same changes. (confirmed)
