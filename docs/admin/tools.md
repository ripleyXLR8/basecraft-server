# File tools (ADM-04)

FileMaker Server 26 ships a command-line developer tool that works on closed `.fmp12` files. This page lists its operations, from the public Claris documentation (the *Claris FileMaker Developer Tool Guide*, "Command-line parameters"), then what `basecraft-server tool` does.

## 1. What FileMaker Server's tool does

- **Form.** `<tool> --<command> <positional arguments> [options]`. Most options have a long and a short form (`-target_filename` / `-t`). Every command takes `-force` / `-f` (overwrite an existing target), `-verbose` / `-v` and `-quiet` / `-q`.
- **Files.** The source file must be closed. Without `-target_filename` the tool makes up a target path; an existing target is an error unless `-force` is given.
- **Accounts.** Most commands take an account name and password of the file; an encrypted file also needs `-encryption_key`.
- **Exit code.** 0 on success, anything else on failure, with a message.
- **Commands.** `--copy`, `--clone` (no records), `--copyCompress`, `--copySelfContained` (external container data embedded), `--saveAsXML`, `--enableEncryption` (`-sharedID`, `-passcode`, `-passcode_hint`, `-keep_open_storage`), `--removeEncryption`, `--removeAdminAccess`, `--enableKiosk`, `--changeAccountPassword` (`-target_useraccount`, `-new_password`), `--recover` (`-generate rebuild|datablocks|asis`, `-rebuildIndex now|later|false`, `-skipSchema`, `-skipStructure`, `-keepCaches`, `-bypass`), `--checkConsistency`, `--resetFileUUID`, `--renameFiles` (`-source_filelist`, `-regex`, `-replace_text`, `-target_folder`), `--querySize` and `--sortBySize` (`-target_tablename`, `-target_fieldname`, `-query_index`, `-exclude_container`, `-size_unit bytes|kb|mb|gb`, `-quantity`, `-csv_format`), `--uploadDatabases`.

## 2. What basecraft-server does

```
basecraft-server tool --help
basecraft-server tool --copy Contacts.fmp12 Admin - -t "Contacts copy.fmp12"     (password on standard input)
basecraft-server tool --enableEncryption Contacts.fmp12 Admin - -s shared -p - -h "hint"
basecraft-server tool --checkConsistency Contacts.fmp12
```

The same command names, positional arguments, long and short options as in §1. A password, `-encryption_key`, `-passcode` or `-new_password` given as `-` is read from standard input, one line each, in that order on the command line, so that it does not show in the process list. Passwords are never printed. Run the tool on files the server is not hosting (stop the server, or close the file in the Admin API, first). Exit code: 0 success, 1 failure, 2 a command line the tool does not understand.

### 2.1 Who may do what

Every command that reads or writes a file's contents logs in with the account given on the command line, and refuses unless its privilege set has **full access**. There is no default account: both name and password must be given. Nothing in the tool opens, decrypts or changes a file without them.

`--recover` and `--checkConsistency` take no account, as in the public reference: they never change the source, and the recovered file keeps the source's accounts and encryption. An encrypted file needs its encryption password for every command.

### 2.2 Commands

| Command | What it does | Default target |
|---|---|---|
| `--copy` | the file as it is | `<name> Copy.fmp12` |
| `--copyCompress` | the same items in full pages | `<name> Compacted.fmp12` |
| `--clone` | a compacted copy without records | `<name> Clone.fmp12` |
| `--copySelfContained` | external container files (read from the source's folder) embedded | `<name> Self-contained.fmp12` |
| `--saveAsXML` | the structure as XML; calculations as text; `-include_details` | `<name>.xml` |
| `--enableEncryption` | an encrypted copy, with `-passcode`, `-sharedID` (both required) and `-passcode_hint`. Given an encrypted source and its `-encryption_key`, it changes the encryption password. | `<name> Encrypted.fmp12` |
| `--removeEncryption` | a plain copy of an encrypted file | `<name> Decrypted.fmp12` |
| `--changeAccountPassword` | the password of `-target_useraccount` (name in any case) becomes `-new_password` (empty if left out); the file is rewritten in place | — |
| `--recover` | the recovery of BaseCraft's store, with the options of §1 | `<name> Recovered.fmp12` |
| `--checkConsistency` | the consistency check: blocks in all, bad blocks, one line per error; exit code 1 when a block is bad | — |
| `--renameFiles` | see §2.3 | the first file's folder |
| `--querySize` | bytes of the record data of every table, of one table (`-tt`), of one field (`-tt -tf`) or of its index (`-qi`) | — |
| `--sortBySize` | the fields of `-tt` by record data (or index, `-qi`) size, largest first; `-quantity`, `-csv_format` | — |
| `--removeAdminAccess` | a copy without the accounts whose privilege set has full access, so nobody can change the design any more; prints the accounts removed. Refused when the guest has full access, or when no active account without full access would be left to open the copy. The source is kept | `<name> No Admin.fmp12` |
| `--resetFileUUID` | a copy with a new random file UUID (version 4); prints it. The UUID seeds each account record's check, so every account record is written again with its check recomputed (and BaseCraft's account check run on the result); passwords, privileges and records are unchanged | `<name> New UUID.fmp12` |
| `--uploadDatabases` | see §2.4 | — |

Copies of an encrypted file stay encrypted with the same password (new page IVs). Every target is written through a temporary file and renamed; the source is never a target.

**Sizes.** The record data of a field is the sum of its stored values in the table's records; its index size is the stored keys and record lists. Container data stored outside the file is never counted; `-exclude_container` also leaves out container fields from a table's total. These figures come from BaseCraft's own reading of the file and may not match FileMaker Server's to the byte.

**Recover.** `-generate rebuild` scans the blocks and rebuilds the file (the default), `datablocks` copies the logical structure (as a compacted copy), `asis` copies the blocks as they are. This mapping of the two last names is ours; the public reference does not explain them.

### 2.3 Renaming files

`--renameFiles <user> <password> -sl <files or folders> -rg <regex> [-rt <text>] [-t <folder>]`: every `.fmp12` file listed (a folder gives its `.fmp12` files) is written into the target folder under its name with every match of the regular expression `-rg` replaced by `-rt` (in the name without its extension). In each file, the external data sources whose paths name a file of the set, with or without `.fmp12`, in any case, are changed to the new name; variable paths (`$$path`) are left alone. Two files may not end up with the same name. The originals are not removed.

`-rg` is a regular expression (the Rust `regex` crate's syntax: no look-around nor back-references); text without special characters matches itself, as before. `-rt` may name groups: `$1`, `${name}`; `$$` is a literal `$`. An invalid expression is reported as an error and nothing is written.

Every command that changes a file (`--enableEncryption`, `--removeEncryption`, `--changeAccountPassword`, `--removeAdminAccess`, `--resetFileUUID`, `--renameFiles`) needs the name and password of one of its full access accounts, given by the user; `--removeAdminAccess` and `--resetFileUUID` write a copy, so the original stays as it was. The default target names of these two are ours.

### 2.4 Uploading

```
basecraft-server tool --uploadDatabases localhost admin - -sl Contacts.fmp12 Invoices.fmp12 [-t folder] [-port 443]
```

`<host> <user> <password>` are the server administrator's (SEC-05), not a file's account. The files (or the `.fmp12` files of a folder) go to the basecraft-server running on this machine through its Admin API's upload (`POST /databases/upload`, [admin-api.md](admin-api.md)), on the loopback address in clear as `fmsadmin` does; `-port` is the server's HTTPS port. The server checks each file and writes it into its database folder, never over an existing file. Only `localhost`, `127.0.0.1` and `::1` are accepted: another host would need TLS with certificate checks, and the project has no root certificate store. Encrypted files are refused by the server.

### 2.5 Not done

- `--enableKiosk`: refused with a message; where a file keeps its kiosk setting was not observed.
- `--uploadDatabases` to another machine (§2.4).
- `--saveAsXML`'s `-catalog_list`, `-split_catalogs`, `-plugin_folder`, `-standalone_binaryData`; `--recover`'s `-bypass`; `--enableEncryption`'s `-keep_open_storage` is accepted and open-storage container files are always left where they are (they are not moved into secure storage).
