# Network access and security (SEC-01, NET-04, SEC-02, SEC-04)

Who may reach the hosted files, from where, and how many at once; failed logins; encrypted files; the server certificate. First what FileMaker Server 26 does, from the public Claris documentation; then what basecraft-server does and what FileMaker Pro 26 shows, from sessions between FileMaker Pro 26 and basecraft-server.

## 1. What FileMaker Server does

### 1.1 Extended privileges

Each privilege set of a file lists the extended privileges that let its accounts in through each door:

| Keyword | Door |
|---|---|
| `fmapp` | FileMaker Pro and FileMaker Go over the network (port 5003) |
| `fmrest` | FileMaker Data API |
| `fmodata` | OData |
| `fmxml` | XML Custom Web Publishing |
| `fmwebdirect` | FileMaker WebDirect |

An account without the keyword for a door cannot open the file through it, whatever its password. An extended privilege can also be granted to every user of the file at once (the file then needs no per-set entry).

### 1.2 Filter databases

Admin Console › Configuration › FileMaker Clients › "Filter databases in Client Application", **enabled by default**. When it is on, a user sees only the files their account can open: in FileMaker Pro's Hosts dialog, FileMaker Go's Launch Center, WebDirect's Launch Center, and the Data API's database names. The documentation warns that turning it off may expose the list of files. With it on and the server preference `DenyGuestAndAutoLogin` set, the Data API's database names need credentials.

### 1.3 Connections and idle clients

- **Maximum connections.** `fmsadmin set serverconfig PROCONNECTIONS=…` sets the maximum number of FileMaker Pro client connections. FileMaker error 812 is "Exceeded host's capacity".
- **Session timeout.** Configuration › FileMaker Clients sets how long a FileMaker Pro or Go client may stay idle. It only applies to accounts whose privilege set has "Disconnect user from FileMaker Server when idle" (Edit Privilege Set dialog). [Full Access] never has it, so full-access users stay connected. A disconnected client must reopen its files.

### 1.4 Address filtering

The public FileMaker Server 26 documentation describes no list of client addresses for port 5003; it relies on the operating system's firewall. FileMaker Cloud has one (Configuration › FileMaker Clients › IP Address Filtering: IPv4 addresses with an optional prefix length), and the Admin Console can be restricted to some addresses.

### 1.5 Encrypted files

A file encrypted with FileMaker Pro's Encrypt Database (encryption at rest) opens on FileMaker Server only with its encryption password. The administrator gives it when opening the file in the Admin Console, the `fmsadmin open` command or the Admin API (`key`), and may let the server save it ("Save the encryption password"), so the file opens by itself afterwards, at each start included. Clients then work on the file as on any other; their own accounts and passwords are unchanged.

### 1.6 Server certificate

FileMaker Server presents a default certificate that FileMaker Pro does not trust. The Admin Console (Configuration › SSL Certificate), `fmsadmin certificate` and the Admin API create a certificate signing request, import the certificate a certificate authority issued (with its intermediates), and delete it. Importing a new certificate is how it is renewed.

## 2. What basecraft-server does

### 2.1 Options

| Option | Effect | Default |
|---|---|---|
| `--allow-ip LIST` | Only clients in these ranges may connect. | everyone |
| `--deny-ip LIST` | Clients in these ranges may not connect, even if allowed. | nobody |
| `--list-all-files` | "Filter databases" off: the file list shows every hosted file, without asking for credentials. | filtered |
| `--max-clients N` | At most N FileMaker Pro clients logged in at once. | no limit |
| `--idle-minutes N` | Session timeout, in minutes. | none |

`LIST` is a comma-separated list of IPv4 or IPv6 addresses, each with an optional prefix length: `192.168.1.0/24,10.0.0.7,fe80::/10,::1`. Both options may be repeated. An IPv4 client on an IPv6 socket (`::ffff:a.b.c.d`) matches IPv4 ranges.

Example: `basecraft-server --databases DIR --allow-ip 192.168.1.0/24 --deny-ip 192.168.1.66 --max-clients 20 --idle-minutes 60`.

### 2.2 Address lists

- Checked when a TCP connection is accepted, on port 5003 and on the HTTPS port (Data API, container uploads). A refused connection is closed before anything is read or sent, and the server logs `<address> refused: address not allowed`.
- FileMaker Pro 26 then behaves as with a host it cannot reach: opening a file shows "The file "…" could not be opened. (Not found)"; a file already open shows "Reconnecting…" with a Close File button and retries.
- On a Windows machine, a client on the same machine connects from `127.0.0.1`, whatever loopback address the server is bound to.

### 2.3 Privileges at each door

| Door | Check |
|---|---|
| Port 5003, file list (`0x4D`) | the account's set has `fmapp` (or the file shares it with all users); otherwise 9 |
| Port 5003, LOGIN (`0x50`) | same; then the result below |
| Data API login | the set has `fmrest`; otherwise 401 with code 9 |

Account checks, in FileMaker's order (authentication.md §4.3):

| Account | Port 5003 | Data API |
|---|---|---|
| unknown name or wrong password | 212 | 401, 212 |
| inactive | 210; FileMaker Pro 26 shows the same alert as for a wrong password | 401, 212 |
| "must change password", or password expired | 211; FileMaker Pro 26 asks for a new password | 401, 212 |
| [Guest], when active | FileMaker Pro's "Sign in as Guest" sends the guest account's stored name (`[` U+E002 `]`) as the account name; no password is checked; it is accepted if the guest's set has `fmapp`, else 9; inactive: 210 | the name `[Guest]` is not an account: 212 |

### 2.4 File list

- Filtered (default): as before (authentication.md §3.1) — no credentials: 18 and FileMaker Pro asks for an account; then only the files where that account logs in and has `fmapp`; none: 9, or 212 if the password was wrong. "Sign in as Guest" in that dialog lists the files whose active guest has `fmapp`.
- `--list-all-files`: every hosted file that is not closed, with or without credentials; FileMaker Pro's Hosts dialog shows them at once without a login dialog. Opening a file still needs an account of that file.
- The Data API's `GET /databases` follows the same option: with Basic credentials and the filter on, only the files that account can log in to with `fmrest`; without the filter, every open file.

### 2.5 Maximum clients

A FileMaker Pro client counts from its first successful LOGIN until its session ends (Disconnect, or a lost connection not resumed in time). A LOGIN that would go past `--max-clients` gets 812; a client already counted may open more files. FileMaker Pro 26 shows "The host's capacity has been exceeded. Try again later." Data API sessions are not counted.

### 2.6 Session timeout

- The time since a session's last `Perform` is checked at each `Tickle`. While the user does nothing, FileMaker Pro 26 sends only `Tickle`s, about once a minute, so the timeout takes effect up to a minute late.
- A session times out if one of its files is open with an account whose privilege set has "Disconnect user from server when idle" (not [Full Access]). The server sends a GIOP CloseConnection, closes the TCP connection and ends the session: its locks go and it no longer counts towards `--max-clients`.
- FileMaker Pro 26 then reconnects by itself, reopens the file and logs in again with the account it used; the user sees nothing. How FileMaker Server tells a client it was disconnected for idleness was not captured (setting a timeout on the reference server needs administrator credentials).

### 2.7 Lock-out after failed logins (NET-04)

| Option | Effect | Default |
|---|---|---|
| `--lockout N` | Failed logins that lock an account (0: never). | 5 |
| `--lockout-minutes N` | How close together the failures must be, and how long the lock lasts. | 5 |

- Counted per file and account name (names compare ignoring case), across port 5003 (LOGIN and the file list) and the Data API: an account guessed through one door is locked at the other. Only a wrong password (or an unknown name) counts; an inactive account or a missing privilege does not.
- Listing the databases with credentials (Data API, OData) tries them on every file and counts nothing against the files; credentials no file takes count one failure for the list alone, which then answers empty for that account name until the window has passed.
- After N failures in a row, each within the window of the one before, the account gets 214 ("Too many login attempts") until the window has passed since its last failure, even with the right password: its password is not checked while it is locked. A successful login clears the count. Other accounts, and the same account in other files, are not affected.
- The file list: a file whose account is locked is left out; if that leaves none, the reply is 214. The Data API answers 401 with code 214.
- The log says when an account is locked, never the password.
- The number of failures is ours: the public Claris documentation gives none, and FileMaker Server's own counters were not captured. The 5 minutes are the ones FileMaker Pro 26 names when it gets 214.
- FileMaker Pro 26 (checked on basecraft-server with `--lockout 3`): each wrong password shows the usual "account name and password" alert and the login dialog again; the attempt after the lock shows "The account name is temporarily locked and cannot access this file. Try again in 5 minutes." and the open is abandoned, right password or not. Meanwhile another account opens the file, and once the window has passed the locked account logs in again.
- Administrators have the same lock-out on the Admin API ([admin-api.md](admin-api.md) §2.1).

### 2.8 Encrypted files (SEC-04)

| Option | Effect |
|---|---|
| `--ear-keys FILE` | The key file: a JSON object of file name → encryption password, e.g. `{"Contacts.fmp12": "…"}`. Written by hand or by the Admin API's `saveKey`. |

- At start, an encrypted file of the database folder opens with its password from the key file. Without one (or with a wrong one) it is listed as closed and FileMaker Pro clients cannot open it, until an administrator opens it with `PATCH /databases/{id}` and `{"status": "OPENED", "key": "…"}` ([admin-api.md](admin-api.md) §2.4); `"saveKey": true` keeps the password in the key file, `false` removes it.
- The file is decrypted in memory with BaseCraft's reader. Every save (a client's commit, a schema change, a server script, the Data API) writes it encrypted again, with the same password, hint and keys, atomically as for any file. Nothing decrypted is written to disk.
- Closing an encrypted file whose password is not saved drops the decrypted copy: it needs the password again to open.
- Backups copy the encrypted file as it is on disk; verify and clone decrypt it in memory, and the clone is encrypted again. A backup made by `basecraft-server backup` (offline) cannot verify or clone an encrypted file: it is reported as failed, the copy is kept.
- The password never goes to the log. The key file holds passwords in clear: keep it outside the database folder, readable by the server's account only (on Unix basecraft-server writes it with mode 600).
- FileMaker Pro clients log in with the file's own accounts, as for any file. Checked with FileMaker Pro 26 on a file encrypted by `basecraft-server tool --enableEncryption` and hosted with `--ear-keys`: login, edit and commit; after the file was closed and opened again from the server console (password from the key file) the edit was there; the saved file, copied and opened in FileMaker Pro 26 itself, asked for the encryption password and showed the same edit. The saved file holds no edited text in clear.

### 2.9 Guest and automatic login denied

The public Claris documentation describes a server preference, `DenyGuestAndAutoLogin`, that keeps out clients who would get in without typing an account: the [Guest] account and files set to log in automatically (File Options › "Log in using"). basecraft-server keeps it as `security.denyGuestAndAutoLogin` in the settings file ([settings.md](settings.md)), also set through `PATCH /server/config/security` ([admin-api.md](admin-api.md)). Off by default. When on:

- "Sign in as Guest" is refused as for an inactive guest (210), at LOGIN and in the file list, even when the file's guest is active. Applies at once.
- A file whose "Log in using" is on is not opened (at start, by the Admin API, `fmsadmin` or the console); it stays closed with a warning in `Event.log`, as for `requireSecureDB`. Applies to the next open: a file already open stays open.
- The Data API's database names need credentials when "Filter databases" is on: without them the list is empty.

Not checked with FileMaker Pro 26 (the alert FileMaker Pro shows is not known).

### 2.10 What a logged-in account may do

The rights below are those of the account's privilege set. How FileMaker Server answers in these cases is to verify; ours is error 9.

| Door | Check |
|---|---|
| Port 5003, record commands (create, next serial number, commit, delete, container data) | the set's create, edit and delete rights on the table, and its rights on the fields changed (see below for fields that enter their own value). Rights limited by a calculation are let through: the calculation is not evaluated here |
| Port 5003, downloads and queries | fields without access, and every field of a table whose records cannot be viewed, are left out, with the exceptions of §2.12 |
| Port 5003, structure commands, and `QUERY` steps that write | [Full Access] |
| Scripts, at every door | a script the set has no access to does not run; the Data API and OData do not list it |
| Data API | a layout the set has no access to is missing (105); one whose records are view only refuses changes, and one whose records have no access refuses record reads and finds too, also as `layout.response` |

Exceptions and open points at port 5003:

- **Fields that enter their own value.** An account without the right to modify such a field may still send a value for it, and the value is not compared with what the field would enter. In a new record: every calculation and summary field, and every field with an auto-enter option. In a record the file already has: calculations and summaries, modification stamps, "last visited" values, lookups and auto-enter calculations only; creation stamps, serial numbers and constants are held to the field's rights.
- **Duplicate Record** sends the copied value of a field the account may not modify. In a new record such a value is accepted when another record of the table holds exactly the same one. A field hidden from the account is not sent by the client: it is **empty in the copy**, while a copy made in a file opened from disk holds it. (confirmed; open)
- **Scripts with full access privileges.** An account that may run a script set to run with full access privileges is not held to the record rights: the script's commits are taken to arrive as the account's own (to verify), and cannot be told from others. For the same reason nothing is left out of what it reads (§2.12).
- **Fonts.** The one `QUERY` insertion seen in the protocol captures adds a font record to `[25]` (schema.md §1). FileMaker Pro sends it for any account that styles text with a font new to the file, then uploads the font catalogue `[25].[1]`. Refused, it tells the user nothing and stores a font number the file gives to another font. (confirmed) So an account that may create or edit records in some table may add a font the file lacks, and a catalogue that still lists all the old ones; it changes or removes none.

### 2.11 Limits before a login

- At most 4,000 TCP connections are open at once, on both ports together; the next is closed at once and logged. No option sets it yet. A read that waits longer than the idle time-out (150 s), or a write longer than 30 s, ends its connection.
- A connection id is served only to the address its session was opened from; from another it is unknown, and FileMaker Pro makes a new `Connect`. The HTTPS port applies the same rule to the connection id in the session key of `/fmws`. After 5 requests with an unknown id the TCP connection is closed.
- HTTPS port: a request head holds at most 64 KB and takes at most 60 s; a request whose length can be read in two ways gets 400. A body over 64 KB is read only for a request that is logged in; otherwise the refusal comes at once.
- The Data API, OData and container URLs answer clear HTTP to the same machine only (403 otherwise), as the Admin API does.
- FileMaker Pro's container uploads (`/fmws`) need a session logged in to a file; it lists that session's files only (all with `--list-all-files`), and a session can insert only what it uploaded itself.
- The log holds no query string of a request, and only the lengths of script parameters and results.
- The settings, schedule, administrator, key and certificate files are written with mode 600 on Unix, from their creation.

### 2.12 What a FileMaker Pro client may read (port 5003)

FileMaker Pro reads whole records and applies the account's rights itself: public Claris documentation says the user "will see `<No Access>` instead of the field data", and can still browse records they may not view. No capture shows an account with a field or a table without access, so what FileMaker Server sends it is (to verify). basecraft-server leaves out what nothing in the file shows FileMaker Pro to need.

**What sends data.** Every reply that carries record data, and what is done there for a hidden field:

| Path | Hidden field |
|---|---|
| `0x5A`, `0x0F` (a record, a table, the whole file, one value; also in pieces), `0x5C` kinds 0 and 1 | the value is missing, as an empty field is. The record's node and modification count stay |
| the same, on an index `[T].[1].[F]` or a global value `[T].[8]` | missing |
| the same, on a stored container `[T].[31].[5].[id]`; `0x5F` for its file outside the database | missing (`0x5F`: error 9), when only hidden container fields use it. The record keeps the container's id: the client counts uses with it (containers.md §5) |
| `0x56` find, join, projection | the field matches as if it were empty in every record |
| `0x56` summary, value list | an empty value; no row |
| `0x56` step `2a`, `29` | an empty value; not there |
| `0x59` and lock replies, notifications, `[T].[13]`, `[TO].[7]` | no value in them: record ids and modification counts, sent as before (the user still browses the records) |
| `0x1E`, Data API, OData | the server applies the rights itself |

**Hidden fields.** A field set to "no access", and every field of a table whose records have "no access" for viewing, unless:

1. the account has [Full Access], or may run a script set to run with full access privileges. The script reads on the client, and its reads cannot be told from others: **one such script open to the account and nothing is left out for it**;
2. the file's structure reads the field: match or sort field of a relationship, formula of a field, of a custom function or of a record limit, lookup source, summary, value list; or its name is in a text of one of those formulas (`Evaluate`, `GetField`, `ExecuteSQL`). The same for relationships, formulas and value lists of the other files hosted at the login. If a formula cannot be read, nothing is left out of the file;
3. the field is validated as unique or existing (the client asks the host for duplicates);
4. the field is computed by the client when it writes the record: stored calculations, lookups, auto-enter calculations, modification stamps, "last visited". Without the old value the client could write a wrong one.

A name put together by a formula while it runs, and a file that is not hosted here but uses the field in a relationship, are not seen by rule 2.

**Writing back.** A client sends back the whole record as it has it. At `COMMIT_RECORDS`, a value of the stored record that the client neither sends nor lists as changed is kept, for every account: a client logged in again with another account may still hold a record without its hidden fields. A hidden field the account may not modify keeps its value whatever is sent, and the reply does not tell. FileMaker Pro lists every field a user empties: with the keyboard, Clear, Set Field, Replace Field Contents and Import. (confirmed, experiment 7)

**Still sent (open):** the fields of rules 1 to 4; records whose viewing is limited by a calculation (the engine could evaluate it, at one evaluation per record and per command, but whether FileMaker Pro takes a record without values for one it may not view is not known); container ids and their MD5; the names and definitions of everything in the structure.

**Checked on 2026-12-25 with FileMaker Pro 26 against basecraft-server** (not against FileMaker Server, whose replies are still unknown): 1, hidden values do not leave the host, `<No Access>` on screen; 2, `0x0E` lacks the hidden field and the file keeps it; 3, the records showed the hidden fields empty until the `0x201` after LOGIN was added; 4, 5, 8, 10 and 11, the same result as the file opened from disk; 7, see "Writing back"; 9, the client sends the container's id and `0x57` −1, its data stays on the host. 6 was not run.

**Experiments**, each with FileMaker Pro 26 against FileMaker Server 26 first (what it sends), then against basecraft-server (what the user sees), the traffic captured on port 5003. File `Rights.fmp12`: table Contacts (Id serial, Name, Secret text, Pic container; three records, Secret = `S-one`, `S-two`, `S-three`), table Private (Note; two records), a layout for each table with all its fields, no script. Account `lim` (test123), set "Limited": Contacts all rights but Secret and Pic "no access"; Private no view, create, edit nor delete; `fmapp`.

1. **Browse.** Log in as `lim`, go through both layouts, sort Contacts by Name, close. Look for `S-one` (SCSU XOR `5A`) in the replies to `0x5A` and `0x5C`. On FileMaker Server: is it there? On basecraft-server it must not be; expected on screen: `<No Access>` in Secret, Pic and Note, three and two records counted, no alert, no repeated download of a record.
2. **Edit and commit.** As `lim`, change Name of record 1, commit; open the file as Admin on another machine: Secret must be `S-one`. On the wire: which fields does `0x0E` hold, and which does the set of `0x46` list?
3. **Log in again.** In the window of step 2, run Re-Login as Admin (script step, script open to Admin only). Does the client download the records again, or show Secret empty? Then change Name and commit: Secret must stay. If it shows empty, a `0x201` on `[T].[5]` after the LOGIN is the thing to try next.
4. **Calculation on a hidden field.** Add `Shown = Upper ( Secret )`, unstored, visible to `lim`, then the same stored. What does `lim` see in Shown on FileMaker Server, and is Secret in the replies? If FileMaker Pro shows nothing or never gets Secret, rule 2 can drop formulas.
5. **Relationship on a hidden field.** Relate Contacts::Secret to a table Orders with a field Code, portal on the Contacts layout. As `lim`: are there rows? Does the join step name Secret, and does its input hold a key? If there are no rows, rule 2 can drop match fields. Again with the relationship in a second file, not hosted.
6. **Script with full access privileges.** Add a script "Peek", set to run with full access privileges, `Show Custom Dialog [ Contacts::Secret ]`, executable by `lim`. As `lim`, browse, then run it. Is Secret in the replies before the script runs? Does the client download the record again when it runs, and does anything in the command header or stack differ then? If so, rule 1 can be limited to those commands, and its commits as well.
7. **Emptied field.** As Admin, delete the text of Name in record 2 with the keyboard, commit; again with Set Field `""`, Replace Field Contents and Import over existing records. Is Name's id in the set of `0x46` each time? If not, the rule of "Writing back" would keep the old text: it must then hold only for fields some set hides.
8. **Limit by calculation.** Give `lim` view of Contacts limited to `Name ≠ "Grace"`. As `lim`, browse and find. Are the values of Grace's record in the replies of FileMaker Server; what does its reply hold instead; is the record in the results of a find on Name?
9. **Containers.** As `lim`, show record 1 with a picture in Pic; then give `lim` the right to delete, and delete the record. Is the container's id in the record's download, is its data asked for, and is `0x57` −1 sent?
10. **Records that can be created but not viewed.** Give `lim` create on Private. As `lim`, create a record with a Note and commit. Is the record downloaded again, and what does it hold? Again with Note validated as unique, for a value already used: which program is sent, and is the value refused?
11. **Stored calculation and lookup without access.** Set `Hash = Secret & Name` (stored) to "no access", then as `lim` change Name. Is Hash in `0x0E`? If it is computed by the host or always sent, rule 4 can drop stored calculations.

## 3. Server certificate (SEC-02)

| Option | Effect |
|---|---|
| `--tls-cert PEM --tls-key PEM` | A fixed certificate and key. |
| `--tls-self-signed` | A new self-signed certificate at each start. |
| `--certs DIR` | The certificate folder: TLS with the folder's certificate, or a self-signed one until a certificate is imported. Replaces the two options above. |
| `--certs-secret FILE` | Where the secret the folder's keys are encrypted with is kept (default: `server.secret` in the folder). |

The folder holds `server.pem` (the certificate, then its intermediates), `server.key` (its key), and after a request `request.csr` and `request.key`. Both keys are written encrypted with the server's secret, as PKCS #8 `ENCRYPTED PRIVATE KEY` PEM (PBES2: PBKDF2-HMAC-SHA256, AES-256-CBC). The secret is 32 random octets in hexadecimal, made at the first request or import. Like the key file of encrypted databases (§2.8), keep it outside the folder (`--certs-secret`) and readable by the server's account only; on Unix, keys and the secret are written with mode 600. An unencrypted `server.key` put there by hand is still read.

```
basecraft-server certificate request --certs DIR --subject "/CN=fms.example.com/O=Example/C=FR"
    (prints the request; send it to a certificate authority)
basecraft-server certificate import --certs DIR --cert issued.pem [--chain intermediates.pem] [--key key.pem]
    (an encrypted key.pem: its password is read from standard input)
```

- A request makes a new elliptic-curve key (`--curve prime256v1`, the default, or `secp384r1`); the host name of `CN` is also the request's subject alternative name. FileMaker Server's requests use RSA keys, which rcgen with the ring provider cannot make.
- An import checks that the key fits the certificate (the request's key when `--key` is not given) and that the certificate has not expired (`--allow-expired` to force), then writes the folder.
- A password-protected key (PKCS #8 `ENCRYPTED PRIVATE KEY`, as `openssl pkcs8 -topk8 -v2 aes-256-cbc` writes it) is imported with its password: standard input for the command line, `password` for the Admin API, `--keyfilepass` for `fmsadmin` (public Claris documentation). A wrong or missing password is refused with a message; the password is never logged nor written: the key is stored encrypted with the server's secret instead. Older PEM encryption (`Proc-Type: 4,ENCRYPTED`) is not read.
- The running server presents the new certificate on port 5003 and the HTTPS port without a restart: at once when it comes through the Admin API ([admin-api.md](admin-api.md) §2.7), within a minute when `server.pem` changes on disk (the command line, or a renewal tool writing there). Connections already open keep the old one.
- FileMaker Pro stays in TLS only with a certificate Windows trusts for the host name it was given (NET-14, [tls.md](../protocol/tls.md)).
- Not done: RSA keys made by a request, the multipart import, Let's Encrypt.

## 4. Not done

- FileMaker Server's own message to a client disconnected for idleness (§2.6).
- Admin Console address restrictions (no Admin Console yet).
- The other doors (`fmxml`, `fmwebdirect`): not served.
- Giving an encryption password from the server console: `open` there works only for a file whose password is in the key file (the Admin API takes one).
