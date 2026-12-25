# Perform Script on Server (HOST-04)

Observed between FileMaker Pro 26.0.1 and FileMaker Server 26.0.3 on a test file (table Contacts, five records) holding five server scripts: Echo (`Exit Script` of the parameter and `Get ( AccountName )`), Records (new record, `Set Field`, commit, a find, an edit, commit, `Exit Script` of the found and total counts), Error (a find that matches nothing), UI (`Show Custom Dialog` and `Beep`, each followed by `Get ( LastError )`) and Long (a four-second loop). Client scripts called each one with and without "Wait for completion" and read `Get ( ScriptResult )` and `Get ( LastError )`. Sources: protocol captures and the public Claris documentation (each script step's "Compatibility" table).

Conventions as in [commands.md](commands.md): stacks are listed from the top; `text` is SCSU, XOR-ed with `0x5A`, under a big-endian u32 octet count; `key` is a tree key.

## 1. Request: `0x1E` PERFORM_SCRIPT_ON_SERVER

| From the top | Content |
|---|---|
| u16 | `0` = wait for completion, `1` = do not wait (confirmed) |
| `key` | the script id, e.g. `01 02` `02` = script 2 (confirmed) |
| `text` | the script parameter, evaluated by the client; empty text when there is none (confirmed) |
| 8 octets | zero in every call (to verify) |

The command header names the file, as for the other commands. (confirmed)

## 2. The script's session

- The host runs the script in a session of its own on the hosted file, logged in with the caller's account: `Get ( AccountName )` in the server script gave the calling account. (confirmed)
- FileMaker Server's access log shows the session as `<script> - <account> (FileMaker Script)`, opened and closed around the run. (confirmed)
- Steps the public documentation marks as not supported on FileMaker Server are skipped with error 3 and the script goes on: `Show Custom Dialog` then `Get ( LastError )` gave 3, and so did `Beep`. (confirmed for these two; the others follow the documentation)
- A script on the server runs as if error capture were on (public documentation): no dialog is shown anywhere, the steps' errors only show in `Get ( LastError )`.

## 3. Reply

**Wait for completion.** The reply comes when the script has ended.

| From the top | Content |
|---|---|
| u16 | the server script's last error (`Get ( LastError )` after its last step): `0x0191` = 401 after a find with no match |
| `text` | the `Exit Script` result, empty when there is none |
| u32 | zero (to verify) |

The back channel of the same reply (`FF 00` and messages, [notifications.md](notifications.md) §3) carries, for the caller's subscription:

1. one message per record the script committed: `0x101` new, `0x201` modified (also when the values did not change), `0x401` deleted, on `[T].[5].[R]`;
2. `0x205` on the definition of a field (`[T].[3].[5].[F]`) when the script's find made FileMaker Server build that field's index (seen once, on the first find);
3. the end-of-script message: code `0x2000`, an empty key (`00`, then `00 01`), 25 octets.

Captured examples (after `FF 00`):

```
00000101 0020 00000001 00000000 00000101 0002 001e fffffffb 0004 07 028001 0105 0106 0008   new record [129].[5].[6]
00000201 0020 00000001 00000000 00000201 0002 001e fffffffb 0004 07 028001 0105 0101 0008   record [129].[5].[1] modified
00002000 0019 00000001 00000000 00002000 0002 0017 fffffffb 0004 00 0001                      end of the script
```

**No wait.** The reply is 10 zero octets at once (an empty result, error 0, u32 0); the back channel has nothing for the script. When the script ends, the host calls `Notify` on the caller's connection with the same messages (the changes, then `0x2000`); here 1 s after the call for a short script and 4 s after for the four-second one. (confirmed)

## 4. What the client does

| Case | `Get ( ScriptResult )` | `Get ( LastError )` |
|---|---|---|
| wait, script with `Exit Script ["p=abc acct=Admin"]` | `p=abc acct=Admin` | 0 |
| no wait | empty | 0 |
| wait, the script's last step failed (401) | empty | **0**: the client does not take the server error |
| wait, unsupported steps (their errors 3 returned by `Exit Script`) | `3,3` | 0 |
| wait, four-second script | its result, after 4.1 s | 0 |
| no wait, same script | empty, after 2 ms | 0 |

The client applies the record messages as for another user's commit ([notifications.md](notifications.md) §3): after the Records script, `Show All Records` in the client listed the new record and the edited value with no further step.

Seen only with basecraft-server: a script id the file does not have gives an empty result and error 104 on top; FileMaker Server's answer to that was not captured.

## 5. basecraft-server

- It runs the script with BaseCraft's script engine over the hosted file's database, logged in as the caller (the account and password of the session's login). The database is loaded once per file and kept in step with every commit: the records a client commits are read again one by one; any other change to the file (schema, containers, a full rewrite) loads it again.
- The file is not held while the script runs, so FileMaker Pro clients go on reading and committing. Server scripts and Data API calls on one file run one at a time.
- Steps marked "No" for FileMaker Server in the Claris compatibility tables return error 3 without running.
- Import Records, Export Records, Send Mail, Export Field Contents and Save Records as PDF, which FileMaker Server runs at least in part, are not done yet: they return error 3 too. Any other step that asks the user for a file, or to write, send or open something, ends with error 1.
- The file's OnFirstWindowOpen script runs before the script and its OnLastWindowClose script after it, in the same window and session (public Claris documentation), for Perform Script on Server and schedules. In a Data API script OnFirstWindowOpen does not run, and OnLastWindowClose runs only when a step closes the last window (public Claris documentation); OData scripts do the same (to verify). The result and the error are the requested script's. Layout and object triggers fired by steps (OnRecordCommit, OnLayoutEnter, OnRecordLoad…) run in every server script; the file's OnWindowOpen and OnWindowClose only when a step opens or closes a window (whether FileMaker Server also runs them around the script: to verify).
- A record still open when the script ends is committed; if a validation option or the OnRecordCommit script refuses it, it is reverted (what FileMaker Server does then: to verify). Data API and OData scripts keep it as it is.
- A script the account's privilege set gives no access to does not run: empty result, error 9, as the Perform Script step gives (the code FileMaker Server returns: to verify).
- `Get ( FileName )`, `Get ( FilePath )` (`file:/` and the path on the server; its form on FileMaker Server: to verify) and `Get ( FileSize )` give the hosted file's.
- Each step error is a line of `Event.log`, level Error, id 0: file, script, step name and code, at most 100 per run. On FileMaker Server a script always runs as if Set Error Capture were on, and its errors are written to the event log (public Claris documentation). Known gap: here the errors of steps run after the script itself sets Set Error Capture [On] are not logged; nor are those of Data API and OData scripts.
- Closing the file ends its running scripts, Data API and OData ones included, before their next step: nothing is saved, error 3, even when the file has been opened again meanwhile. A single long step goes to its end first; a save already begun ends before the file is closed. Pausing the file does not end them, but a script that ends while it is paused saves nothing: error 3 (basecraft-server's choice; to verify).
- The next value of a serial number that a script used or set (new records, Set Next Serial Value, Replace Field Contents) is saved as the engine has it, text and leading zeros included, even when no record changed. If the run's changes are not saved, neither are its serial numbers.
- When the script has ended, the records it changed are saved as a client's commit is (in place, indexes updated; changes to container data or accounts go through the engine's save); their messages go to the caller as above and to the other sessions as `Notify` (as for a commit). If another session holds the lock of a record the script changed, committed it while the script ran, or a client was given the id of a record the script created or took a serial number of a table the script created records in (the two could get the same value), nothing is saved and the error is 301. What FileMaker Server does in that case was not captured; so is a change to the file other than record commits during the run. Globals set by the script are not saved.
- The session starts on the layout of File Options › Open › "Switch to layout" when that option is ticked and the layout exists, else on the first layout of a table (public Claris documentation). Checked with FileMaker Pro 26: after File Options › "Switch to layout" was set to a second layout on the hosted file, `Get ( LayoutName )` in a server script gave that layout, and the first layout before.
- After a run whose Perform Find searched a field with no index, "Automatically create indexes as needed" on, stored and not global, the caller and the other sessions get `0x205` on the field's definition `[T].[3].[5].[F]`, after the record messages and before `0x2000`, once per field while the file stays open. The index itself is not written into the file: the host computes it for each find, as for a client's find. FileMaker Pro 26, after a server script found on a field with no index, downloaded that field's definition again and went on without an error.
- A Perform Script on Server step inside a server script runs its script at once, like Perform Script, in the caller's session: same window and found set, its changes saved with the caller's, and `Get ( ScriptResult )` gives its result. FileMaker Server starts another session for it; the difference shows only when the nested script changes the found set, the layout or globals. Checked with FileMaker Pro 26: a client script ran a server script that calls Perform Script on Server, and got the inner script's result and error 0.
- Not yet: an edit that leaves a record's values unchanged is not announced.
- Testing note: FileMaker Pro listens on port 5003 itself. With basecraft-server bound to `127.0.0.1:5003` on the same computer, FileMaker Pro did not answer the host's `LocateRequest` and `Notify` and later dropped the connection; on another loopback address (`127.0.0.4`) and through a relay it answered them. (confirmed)
