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
| Port 5003, structure commands, and `QUERY` steps that write | [Full Access] |
| Scripts, at every door | a script the set has no access to does not run; the Data API and OData do not list it |
| Data API | a layout the set has no access to is missing (105); one whose records are view only refuses changes, and one whose records have no access refuses record reads and finds too, also as `layout.response` |

Exceptions and open points at port 5003:

- **Fields that enter their own value.** An account without the right to modify such a field may still send a value for it, and the value is not compared with what the field would enter. In a new record: every calculation and summary field, and every field with an auto-enter option. In a record the file already has: calculations and summaries, modification stamps, "last visited" values, lookups and auto-enter calculations only; creation stamps, serial numbers and constants are held to the field's rights.
- **Scripts with full access privileges.** An account that may run a script set to run with full access privileges is not held to the record rights: the script's commits are taken to arrive as the account's own (to verify), and cannot be told from others.
- **Fonts.** The one `QUERY` insertion seen in the protocol captures adds a font record to `[25]` (schema.md §1). It needs [Full Access] like the others. Whether FileMaker Pro sends it for a data entry account, when text is styled with a font new to the file, is (to verify); that account would get error 9.

### 2.11 Limits before a login

- At most 4,000 TCP connections are open at once, on both ports together; the next is closed at once and logged. No option sets it yet. A read that waits longer than the idle time-out (150 s), or a write longer than 30 s, ends its connection.
- A connection id is served only to the address its session was opened from; from another it is unknown, and FileMaker Pro makes a new `Connect`. The HTTPS port applies the same rule to the connection id in the session key of `/fmws`. After 5 requests with an unknown id the TCP connection is closed.
- HTTPS port: a request head holds at most 64 KB and takes at most 60 s; a request whose length can be read in two ways gets 400. A body over 64 KB is read only for a request that is logged in; otherwise the refusal comes at once.
- The Data API, OData and container URLs answer clear HTTP to the same machine only (403 otherwise), as the Admin API does.
- FileMaker Pro's container uploads (`/fmws`) need a session logged in to a file; it lists that session's files only (all with `--list-all-files`), and a session can insert only what it uploaded itself.
- The log holds no query string of a request, and only the lengths of script parameters and results.
- The settings, schedule, administrator, key and certificate files are written with mode 600 on Unix, from their creation.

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
