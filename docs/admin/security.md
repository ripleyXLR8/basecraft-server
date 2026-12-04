# Network access (SEC-01)

Who may reach the hosted files, from where, and how many at once. First what FileMaker Server 26 does, from the public Claris documentation; then what basecraft-server does and what FileMaker Pro 26 shows, from sessions between FileMaker Pro 26 and basecraft-server.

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

## 3. Not done

- FileMaker Server's own message to a client disconnected for idleness (§2.6).
- `DenyGuestAndAutoLogin`, Admin Console address restrictions (no Admin Console yet), lock-out after repeated failed logins.
- The other doors (`fmodata`, `fmxml`, `fmwebdirect`): not served.
