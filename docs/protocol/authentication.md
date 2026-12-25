# FileMaker hosting protocol: authentication

This page describes, from the host's side, how account names and passwords travel inside `Perform` commands, how a host recovers them, and how it checks them against the accounts stored in the hosted `.fmp12` file. It is what `basecraft-server` needs to accept logins from unmodified FileMaker Pro 26 clients.

Tags:
- **(confirmed)**: checked against a live session between FileMaker Pro 26.0.1 and FileMaker Server 26.0.3, with the test vectors of §6.
- **(to verify)**: an inference that still needs another capture.

Out of scope: licence keys, OAuth / Claris ID / Windows single sign-on, encryption at rest, and anything that would let someone log in without knowing a password.

## 1. Overview

Three secrets are involved:

| Item | Who chooses it | Where it travels |
|---|---|---|
| **connection salt**, 16 random octets | the host, once per `Connect` | in clear, the first 16 octets of the server identification block returned by `Connect` |
| **command key**, 20 octets | derived (§3) | never sent |
| **keystream**, as long as the protected text | derived from the command key and the connection salt (§2) | never sent |

- Account names and passwords are never sent in clear. Each one is XOR-ed with a keystream before it is pushed on the command stack. (confirmed)
- The host recovers them by applying the same XOR. (confirmed)
- The host then checks the password against the account's stored verifier (§4). The client never sees the verifier during login. (confirmed)

The protection only stops a casual reader of the traffic: everything needed to rebuild the keystream travels on the same connection. Real confidentiality comes from TLS on port 5003.

## 2. Keystream and protected text

**Keystream.**

```
keystream(key, n) = PBKDF2-HMAC-SHA1(password = key (20 octets),
                                     salt     = connection salt (16 octets),
                                     iterations = 1,
                                     length   = n)
```

(confirmed)

**Protected text on the stack.**
1. The text is compressed with SCSU, as for any text on the stack (interfaces.md §2.2).
2. Each octet is XOR-ed with `0x5A`. Every text pushed on the stack gets this XOR, protected or not. For example, `fmapp` travels as `3c 37 3b 2a 2a`. (confirmed)
3. The result is XOR-ed with `keystream(key, n)`, where `n` is the octet count. Every protected item starts again at keystream offset 0. (confirmed)
4. The big-endian u32 octet count is pushed above the protected octets **in clear**. (confirmed)

To recover a text, the host pops the u32 count, pops that many octets, XORs them with the keystream, XORs them with `0x5A`, and expands the SCSU.

**Raw protected blobs.** Some items are raw octet blocks rather than texts: a u16 length (in clear), with the block protected the same way but without the `0x5A` step. (to verify: only the single-sign-on block uses this form, and it is out of scope)

## 3. Command keys

### 3.1 Host-level commands (`0x4D` GET_FILE_LIST, `0x4B` CONNECT_TO_SERVER)

The key is the constant made of twenty `0x63` octets (ASCII `c`). (confirmed for `0x4D`; to verify on the wire for `0x4B`)

GET_FILE_LIST request stack, from the **top** (first popped) down (confirmed):

| # | Item | Protected |
|---|---|---|
| 1 | u16 option flags (observed `0x0008`) | no |
| 2 | u16 (observed 0) | no |
| 3 | text: the extended privilege the caller needs, `fmapp` | no (XOR `0x5A` only) |
| 4 | text: account name | yes |
| 5 | text: password | yes |
| 6 | text: extended privilege again (`fmapp`) | yes |
| 7 | u16 length, then a single-sign-on block (empty: length 0) | yes |
| 8 | remaining octets: an error-information block, 20 zero octets then `ff ff` | no |

The client first tries with no account, then with the operating-system identity, and only then with typed credentials. The reply's top u16 is the result: 18 = credentials needed, 9 = this account may not list files (for example, no `fmapp`), 0 = OK, followed by the file list. (confirmed)

### 3.2 LOGIN (`0x50`)

The key depends on the opened file:

```
N    = ( (NOT open_value) + file_value ) mod 2^32      (u32 arithmetic)
text = N written in decimal ASCII, without leading zeros
key  = password_hash(text, salt = first 10 octets of the connection salt)   (§4.2)
```

(confirmed)

- **`open_value`** is a u32 the host chooses and returns in the `OPEN_FILE` reply (commands.md, `0x4E`). The host keeps it for the file while the file stays open: it was the same in two different connections. (confirmed)
- **`file_value`** is a u32 stored in the file's header block (block 2). The client reads it from the first download after `OPEN_FILE`: `DOWNLOAD_WITH_LOCK` of key `[2]`. A host must serve the same value it uses itself. (confirmed: the value is at the same place in the file and in that reply)
  - The exact field of block 2 that holds it is (to verify). In the test file it sat at file offset 9 450, after the octets `38 01 03 fe`.
- A BaseCraft host may pick any `open_value`, as long as it uses the same one for the key. The simplest choice is to compute `N` from values it controls. (to verify by a BaseCraft-hosted session)

LOGIN request stack, from the top (confirmed):

| # | Item | Protected |
|---|---|---|
| 1 | u32 file-user id (observed 6 = the file id) | no |
| 2 | u8 login type (observed 0 = normal login) | no |
| 3 | text: operating-system user name | no |
| 4 | text: the file's network path, e.g. `fmnet:/<host>/<file>.fmp12` | no |
| 5 | text: interface language, e.g. `French` | no |
| 6 | text: default printer description | no |
| 7 | text: OS version, e.g. `10.0` | no |
| 8 | text: account name | yes |
| 9 | text: password | yes |
| 10 | text: one more protected text (observed empty) | yes |
| 11 | remaining octets: client paths (Documents, Desktop, …), an error-information block, a leading u32 | no |

- Items 3 to 7 are identification data. A host can log or ignore them. Public documents and fixtures must replace them with synthetic values. (confirmed)
- The client's first automatic LOGIN uses the operating-system user name and a single-sign-on block in place of a password. The host answers 212. Then the client shows its login dialog. (confirmed)

LOGIN reply, from the top (confirmed):
- u16 FileMaker error: 0 = OK, 212 = invalid account or password.
- One more octet on failure (`00`). On success, three octets: `01`, then an octet that differed by privilege set (`02` full access, `03` data entry), then `02`. (to verify: their meaning)
- Bottom: u16 `0x0009`.

## 4. Checking a password against the file

### 4.1 Stored verifier

Each FileMaker-authenticated account stores, under the accounts sub-tree `[23].[1].[5].[A]` (BaseCraft `docs/FORMAT.md`, "Accounts"), key 6:

```
01 | salt (10 octets) | hash (20 octets) | check octets
```

- Version octet `01`. (confirmed)
- The check octets are a write-integrity aid: their count is `hash[1] & 0x1F`, and octet `i` = `hash[i] XOR salt[i]`, continuing past the salt into the hash. The login check ignores them. (confirmed)

### 4.2 Hash function

`password_hash(text, salt)`:
1. Decompose the text (accented Latin letters become base letter + combining mark), as BaseCraft's `fmp12::security::password_hash` already does. (confirmed)
2. For each UTF-16 code unit `u` at index `i`:
   - `k = pepper[2i mod 30] * 256 + pepper[(2i+1) mod 30]`;
   - emit `u XOR k` as two big-endian octets.
3. `PBKDF2-HMAC-SHA1(password = those octets, salt, iterations = 1, length = 20)`.

The 30-octet pepper is the constant already used by BaseCraft's file reader:

```
46 69 6c 65 4d 61 6b 65 72 2c 20 49 6e 63 2e 00 ca 3c 23 90 a5 5b 71 74 b6 1d f5 b2 6d 00
```

(confirmed: the same function computes the stored verifiers and the LOGIN key of §3.2.)

### 4.3 Host check, in order

1. Find the account by name in the opened file's account catalogue. FileMaker compares account names without regard to case. (to verify on the wire)
2. If the account is not a FileMaker-authenticated account, refuse with 212. If it is inactive, refuse with 210, before the password is checked; FileMaker Pro 26 shows the same alert as for 212. (210 checked with FileMaker Pro 26 on basecraft-server; FileMaker Server's own code to verify)
3. Compute `password_hash(password, stored salt)` and compare it with the stored hash. On a mismatch, answer 212. (confirmed)
4. Check that the account's privilege set has the `fmapp` extended privilege. Before this was fixed in the test file, listing files with that account answered 9. (confirmed for `0x4D`; to verify for `0x50`)
5. "Must change password", or a password past its privilege set's expiry: 211 after a correct password; FileMaker Pro 26 then asks for a new password. (checked with FileMaker Pro 26 on basecraft-server)
6. Apply the lock-out after repeated failures. basecraft-server refuses a locked account with 214 ("Too many login attempts") before checking its password ([security.md](../admin/security.md) §2.7). (FileMaker Server's counters, timing and code not captured)

**Guest.** FileMaker Pro offers "Sign in as Guest" when the file's [Guest] account is active (it reads that from `[23].[1].[1]` before logging in). It then sends a normal LOGIN, or a file list request, whose account name is the guest account's stored name, `[` U+E002 `]`; the password is not checked. The guest account needs `fmapp` like any other. (seen with FileMaker Pro 26 on basecraft-server)

**Before a login** the host serves `[2]` and `[23].[1].[1]`, nothing else. (confirmed: in every captured session FileMaker Pro downloads both before LOGIN, and FileMaker Server's `[2]` reply carries the whole sub-tree: its values, key 254 included, and its sub-nodes.) `[2]` holds file-level data: format and version, creation and modification stamps, locale (key 13), the file options record (key 24: script triggers, layout shown on open), data formats (key 134) and the LOGIN value (key 254); no account data and no password. basecraft-server also answers a pre-login request for a single key or sub-node under `[2]`, which is part of that same reply: FileMaker Pro 26 asks for `[2].[254]` when it resumes a session after a lost connection (seen on basecraft-server; FileMaker Server not captured reconnecting). The File Options "Log in using" account and password are in `[23].[1].[1]` (keys 16 and 6), not in `[2]`.

Network access rules (address lists, file-list filter, maximum clients, idle disconnect) are in [../admin/security.md](../admin/security.md).

After a successful login the client downloads the account catalogue entry, verifier included, like any other part of the file's structure. (confirmed)

## 5. Host algorithm (summary)

```text
on Connect:            salt16 = random(16); send it as octets 0..15 of the server block
on GET_FILE_LIST:      key = 0x63 * 20; pop as in §3.1; recover(account), recover(password)
on OPEN_FILE:          choose open_value; push it in the reply
on LOGIN:              N = (~open_value + file_value) mod 2^32
                       key = password_hash(decimal(N), salt16[0..10])
                       pop as in §3.2; recover(account), recover(password)
                       check as in §4.3; push the reply of §3.2
recover(blob)        = SCSU-expand( blob XOR keystream(key, len) XOR 0x5A )
```

## 6. Test vectors

These come from a live session with the test accounts `Admin` and `user` (password `test123`) of a test file. No identification data is included.

**Connection**

| Item | Value |
|---|---|
| connection salt | `71 69 65 d2 f5 d6 4f f4 4a b6 bf 24 fc cd fc 10` |
| connection id returned with it | `0xd26569ca` |

**Host-level key** (`63` × 20)

| Item | Value |
|---|---|
| keystream (8 octets) | `b8 ab 2b 3c f8 5c 2d 48` |
| `Admin` on the wire | `a3 95 1c 0f cc` |
| `test123` on the wire | `96 94 02 12 93 34 44` |
| `fmapp` on the wire | `84 9c 10 16 d2` |
| `user` on the wire | `97 82 14 14` |

**LOGIN key**

| Item | Value |
|---|---|
| `open_value` (OPEN_FILE reply) | `0x87865d2f` |
| `file_value` (block 2) | `0x6b09affc` |
| `N` | `3817034444` |
| key | `23 d8 d9 87 cb f7 c4 7b ed f4 55 bd 35 b1 a9 ae 0d 76 0c f4` |
| keystream (8 octets) | `57 b7 ea d8 0e d7 de 5c` |
| `Admin` on the wire | `4c 89 dd eb 3a` |
| `test123` on the wire | `79 88 c3 f6 65 bf b7` |
| `wrong1` on the wire (answered 212) | `7a 9f df ec 33 bc` |

**Stored verifier** of `Admin` / `test123`

```
01 | b7 30 b6 a9 7e f6 47 f2 8b 3d | 41 e7 b0 ba 1f 63 76 ab 2e 15 ab 5b 54 4e 7a 24 2b 8e 36 59 | f6 d7 06 13 61 95 31
```

`password_hash("test123", b7 30 … 3d)` = `41 e7 … 36 59`. (confirmed)

**Replies**
- LOGIN refused: `00 09 00 00 d4`.
- LOGIN accepted (full access): `00 09 01 02 02 00 00`; `01 02` is the key of the account (id 2), not of its privilege set. (confirmed, commands.md §5)
- GET_FILE_LIST top u16: `00 12` with no credentials, `00 09` for an account without `fmapp`, `00 00` when the list follows.
