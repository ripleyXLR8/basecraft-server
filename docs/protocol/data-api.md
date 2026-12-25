# FileMaker Data API (API-01)

The Data API is FileMaker Server's REST interface to hosted files. basecraft-server serves it on its HTTPS port (443 by default, `--https-port`), next to the container uploads of FileMaker Pro ([containers.md](containers.md) §6). The port answers TLS and, for tests on the same machine, clear HTTP.

Sources: the public Claris documentation (FileMaker Data API Guide) and replies of FileMaker Server 26 recorded by protocol captures (login errors, a find with no match, record and metadata replies, container URLs). Where neither says, the choice made here is marked **(to verify)**.

## 1. URLs

Every path starts with `/fmi/data/{version}/`, where the version is `v1`, `v2` or `vLatest`; all three behave alike. Path segments are percent-decoded.

| Method | Path after the version | What it does |
|---|---|---|
| GET | `productInfo` | server name, version, and the date, time and timestamp formats |
| GET | `databases` | hosted files, as `{"name": …}` without `.fmp12` |
| GET | `validateSession` | checks the bearer token |
| POST | `databases/{db}/sessions` | log in |
| DELETE | `databases/{db}/sessions/{token}` | log out |
| GET | `databases/{db}/layouts` | layout names and their table occurrence; folders as `{"name", "isFolder": true, "folderLayoutNames": […]}` |
| GET | `databases/{db}/scripts` | script names; folders as `{"name", "isFolder": true, "folderScriptNames": […]}` (how a script folder ends in the file to verify) |
| GET | `databases/{db}/layouts/{layout}` (also `…/metadata`) | the layout's fields, portals and value lists |
| GET | `databases/{db}/layouts/{layout}/records` | a range of records |
| GET | `databases/{db}/layouts/{layout}/records/{id}` | one record |
| POST | `databases/{db}/layouts/{layout}/records` | create a record |
| PATCH | `databases/{db}/layouts/{layout}/records/{id}` | edit a record |
| POST | `databases/{db}/layouts/{layout}/records/{id}` | duplicate a record |
| DELETE | `databases/{db}/layouts/{layout}/records/{id}` | delete a record |
| POST | `databases/{db}/layouts/{layout}/_find` | find |
| POST | `databases/{db}/layouts/{layout}/records/{id}/containers/{field}[/{rep}]` | upload into a container field |
| GET | `databases/{db}/layouts/{layout}/script/{script}` | run a script |
| PATCH | `databases/{db}/globals` | set global fields for the session |

Any other path or method gets HTTP 404 with code 3 **(to verify)**.

## 2. Replies

Every reply is a JSON object with two members:
- `response`: the call's data, `{}` when there is none;
- `messages`: one entry, `{"code": "<FileMaker error number as text>", "message": "<its text>"}`; code `"0"` means success.

The HTTP status follows the code:

| Code | HTTP status |
|---|---|
| 0 | 200 |
| 212 (wrong account or password), 952 (bad or expired token) | 401 |
| 9 and 802 at login | 401 |
| 960 (a parameter, or the body, is not valid) | 400 **(to verify)** |
| any other FileMaker error | 500 |
| body too large | 413, plain text |

Clients must read `messages[0].code`, not only the status: a find that matches nothing is HTTP 500 with code 401 and still carries `dataInfo` (found count 0) and an empty `data` array.

## 3. Sessions

**Log in.** `POST …/sessions` with `Authorization: Basic` (account and password) and an empty JSON body. The account must log in to the file and its privilege set must have the `fmrest` extended privilege (or the file must share `fmrest` with every set).
- Wrong account or password: 212.
- The account logs in but its set lacks `fmrest`: 9.
- No set of the file has `fmrest`, or the file is not hosted, closed or paused: 802.

On success the token is in `response.token` and in the `X-FM-Data-Access-Token` header. Tokens are 32 random octets in hex from the system's secure generator; the log only shows their first six characters, and passwords are never logged.

**Calls.** Every other call under `databases/{db}/` sends `Authorization: Bearer <token>` (the token alone is accepted too: the guide shows both). The token must be for that file.

**Lifetime.** A token unused for 15 minutes expires; each call restarts the period. `DELETE …/sessions/{token}` ends it at once. An expired or unknown token gets 952.

**Limit.** The server keeps at most `dataAPI.maxSessions` sessions at once, all files together (500 unless set; FileMaker Server's own figure to verify). A login past it gets code 956, "Maximum number of database sessions exceeded", with HTTP 500 **(to verify)**; expired sessions do not count, and a logout frees a place at once.

## 4. Records

**Which fields.** A record shows the fields of the layout named in the URL:
- fields of the layout's table by their name;
- fields of other table occurrences as `Occurrence::Field`, with the first related record's value;
- portals by their object name, or their occurrence's name when unnamed, each row with its fields as `Occurrence::Field`, plus `recordId` and `modId`. A field of another occurrence than the portal's shows the first record related to the row's. The rows are those FileMaker Pro shows: Portal Setup's filter applies when it is on, and its sort replaces the relationship's order; without "Allow vertical scrolling" only the rows from the initial row to the number of rows are given (public Claris documentation). `foundCount` counts the rows after the filter, those out of view included (to verify).
- a repeating field gives one key per repetition its layout object shows: the first as `Field`, the others as `Field(2)`, `Field(3)`… (in portals `Occurrence::Field(2)`). An object showing repetitions 2 to 3 gives only `Field(2)` and `Field(3)`.

**Values.**
- Number fields are JSON numbers, with all their digits, when their text is a number (`.5` is written `0.5`), otherwise text (`""` when empty).
- Dates are `MM/dd/yyyy`, times `HH:mm:ss`, timestamps `MM/dd/yyyy HH:mm:ss`, unless the request has `dateformats` (§4.1).
- Containers are a URL (§7), `""` when empty.
- Everything else is text.

**What the account may see.** Reads follow the account's privilege set (the forms and codes to verify):
- a field without access, or of a related record the account may not view, is `""`; its container URL gives 404;
- records the account may not view are left out of ranges, finds and portals, and out of their `foundCount`; a find that matches only such records gets 401, as one that matches nothing; one asked for by its id gets 200;
- a find or a sort on a field without access, or of a table whose records are not viewable, gets 202. Where viewing related records is limited by a calculation, criteria and sorts on their fields still take every related record into account;
- a layout without access is not listed and gets 105; a layout whose records are not accessible gets 9 on reads, and one whose records are view only 9 on writes;
- a script without access is not listed, and gets 9; a value list without access is left out of the metadata; one from a field has only the values of records the account may view, and none when one of its fields is without access.

**A record** in `data`:

```json
{"fieldData": {"Name": "Ada", "Age": 36},
 "portalData": {"Orders": [{"recordId": "7", "Orders::Item": "Pen", "modId": "0"}]},
 "portalDataInfo": [{"database": "Test", "table": "Orders", "foundCount": 1, "returnedCount": 1}],
 "recordId": "1", "modId": "3"}
```

`portalDataInfo` is present when the layout has portals; it carries `portalObjectName` for a named portal. `modId` is the record's modification count.

**Ranges and finds.** `GET …/records` and `POST …/_find` answer:

```json
{"dataInfo": {"database": "Test", "layout": "Contacts", "table": "Contacts",
              "totalRecordCount": 3, "foundCount": 3, "returnedCount": 2},
 "data": [ … ]}
```

Parameters, as query parameters with a leading `_` on GET (`_offset`, `_limit`, `_sort`) and as body members on POST (`offset`, `limit`, `sort`):

| Parameter | Meaning |
|---|---|
| `offset`, `limit` | first record (from 1, default 1) and count (default 100); number or text |
| `sort` | `[{"fieldName": …, "sortOrder": "ascend" \| "descend" \| a value list's name}]`; related fields allowed; `recordId` sorts by the record's id (descending only as the first key). Any other `sortOrder` gets 960 (to verify) |
| `portal` | names of the portals to return (default: all): the object name or the related table's |
| `offset.<portal>`, `limit.<portal>` | rows of one portal (defaults 1 and 50), by either name |
| `layout.response` | build the records with another layout's fields; a layout of another table gets 105 (to verify) |
| `query` (find only) | find requests in order, each `{field: criterion}` in FileMaker's find syntax, `"omit": "true"` for an omit request; a global field gets 400 (public Claris documentation: an error; its code to verify) |

**Writes.**
- Create: `{"fieldData": {…}}` (may be `{}`). The reply has `recordId` and `modId`.
- Edit: `fieldData` with only the fields to change, and an optional `modId`. A `modId` other than the record's gets 306. The reply has the new `modId`. An empty `fieldData` leaves the record and its `modId` as they were (public Claris documentation): only the portal rows and scripts of the request act.
- Duplicate: an empty body; the reply has the new `recordId` and `modId`.
- Delete: no body; the reply is `{}`.

Fields must be on the layout named in the URL, on their own or in a portal; others get 102 (to verify). Calculation and summary fields get 201 whatever the options (to verify). Field names may carry a repetition, `Field(2)`, also for related fields and portal rows; a repetition past the field's count gets 102 **(to verify)**. Values are taken as text, dates in the order `dateformats` asks for (§4.1). Validation options apply unless `options.entrymode` is `"script"`: a failing field gets its validation code (500 to 511). A field with "Prohibit modification of value during data entry" refuses a value with 201 unless `options.prohibitmode` is `"script"` (`"user"`, the default, behaves as data entry does), in `fieldData` and in portal rows alike (public Claris documentation). Privileges apply as in FileMaker Pro: a refused action gets the privilege error (200, 201…). An unknown field gets 102, an unknown layout 105, an unknown record 101.

**Related records** (public Claris documentation; FileMaker Server's error codes for the failure cases to verify):
- `fieldData` may hold a related field, `Occurrence::Field`: the value goes to the first related record (the relationship's sort order). With none, one is made when the relationship allows creating records on that side, as FileMaker Pro does when data is typed in a portal's last row; otherwise 101. The older form `Occurrence::Field.<recordId>` writes that related record.
- **Through more than one relationship.** When the occurrence is several relationships away (Contacts → Orders → Lines), the shortest path is followed, as for reading: at each step the first related record is taken, or one is made when there is none and that relationship allows creation; the last step makes the new record (portal row) or takes the first one (`fieldData`). A step whose match field is empty, or whose relationship does not allow creation, gets 101 and nothing is saved. The records made on the way are validated and saved with the request.
- `portalData`: `{"<portal>": [row, …]}`, the portal by its object name, its occurrence's name or the related table occurrence's name; the portal must be on the layout (102 otherwise). A row with `recordId` (also written `Occurrence::recordId`) edits that related record, with an optional `modId` checked as for the record (306); a row without `recordId` creates a related record, its match fields taken from the record. Row fields are `Occurrence::Field`, or a bare name for a field of the portal's table; a field of another occurrence gets 102 (to verify).
- `"deleteRelated": "Orders.7"`, or a list of these, inside `fieldData`: deletes related record 7 seen through the occurrence or portal `Orders`. A record that is not related to the edited one gets 101.
- Creating a record takes `portalData` too: its rows become records related to the new one.
- Related records are written, validated and committed with the record, in one save: any refusal leaves every record as it was.

### 4.1 Date formats

`dateformats` (body member; query parameter `dateformats` or `_dateformats` on GET) is 0 for US formats (the default), 1 for the file's locale, 2 for ISO 8601 (public Claris documentation). It applies to the dates and timestamps a request writes, to its find criteria, and to the values the reply lists:

| `dateformats` | Written | Read |
|---|---|---|
| 0 | `MM/dd/yyyy`, `HH:mm:ss` | month, day, year |
| 1 | the file's date order and separator, its time separator | the file's date order |
| 2 | `yyyy-MM-dd`, `HH:mm:ss`; timestamps `yyyy-MM-dd HH:mm:ss` (separator to verify) | year, month, day, with `-`, `/` or `.`; a `T` before the time is taken |

In find criteria only the dates are rewritten; operators and ranges (`>=`, `...`) stay. Other values get 960.

### 4.2 Layout metadata

`GET …/layouts/{layout}` lists `fieldMetaData` (the layout's fields), `portalMetaData` (each portal's fields) and, when a field shows a value list, `valueLists`. Each field carries `repetitionStart` and `repetitionEnd`, the repetitions its object shows. Each value list is `{"name", "type": "customList" | "byField", "values": [{"value", "displayValue"}]}`: `value` is what the field stores; for a list that also shows a second field, `displayValue` is the second field's value when the list shows only that, else both values separated by a space (the exact form to verify); for other lists it is the value itself. A list sorted by its second field (or showing only it) has one entry per second value, in that order, each with the first value of the first record holding it, so a value can appear more than once. Lists of related values only are not given display values.

## 5. Scripts

Records, finds, creates, edits, duplicates and deletes accept three script slots, as query parameters on GET and DELETE, as body members otherwise:
- `script.prerequest`: before the request;
- `script.presort`: after the find, before the sort; for a create, edit, duplicate or delete, after the change and before `script`;
- `script`: after the request.

Each slot takes a `.param` (`script.param`, `script.prerequest.param`, `script.presort.param`). The script runs in a window on the request's layout showing the found set or the record. Its outcome is added to `response` as `scriptError` and, when it returns a result, `scriptResult`, with the suffix `.prerequest` or `.presort` for those slots. A missing script gives `scriptError` 104 (9 for one the account has no access to) and the request still runs.

`GET …/layouts/{layout}/script/{script}?script.param=…` runs a script alone and replies `{"scriptResult": …, "scriptError": "0"}`; a missing script is error 104.

Scripts run with the same engine as Perform Script on Server ([scripts.md](scripts.md)): steps FileMaker Server does not run return 3.

## 6. Globals

`PATCH …/globals` with `{"globalFields": {"Occurrence::Field": value}}`. Names must be qualified, the fields global and the repetition one the field has (102 otherwise). The values hold for the session's later calls only; they are never saved to the file.

## 7. Containers

**Upload.** `POST …/records/{id}/containers/{field}/{rep}` (repetition 1 when omitted) with a `multipart/form-data` body. The part named `upload` is the file; its file name is kept without any folder part. The field must be a container of the layout's table, on the layout, with that repetition (102 otherwise). With the URL parameter `modId`, a record whose count differs is left as it was, with 306 (public Claris documentation). A body cut short changes nothing. The reply has the record's new `modId`. A field set to external storage gets its file in `RC_Data_FMS/<file>/` next to the hosted file.

**Download.** A record gives a container as `https://<host>/Streaming_SSL/MainDB/<random>.<ext>?RCType=EmbeddedRCFileProcessor`, with the `Host` the client used. A GET of that path returns the data with a content type taken from the extension. The URL is read as the session that received it and works while that session lasts (15 minutes at most per URL). FileMaker Server answers the first request with a cookie and a redirect to the same URL; basecraft-server sends the data at once, which clients that follow the redirect also accept.

## 8. FileMaker Pro clients of the same file

A Data API call runs as its account on the file's shared database and saves what it changed through the same path as Perform Script on Server (scripts.md §5):
- **Locks.** If a record it changed is locked by a FileMaker Pro client (the client has the record open), or a client committed it while the call ran, nothing is saved and the call gets 301. The call does not hold the file while it runs: clients go on reading and committing. Data API calls and server scripts on one file run one at a time.
- **Notifications.** The records it created, edited or deleted are announced to every FileMaker Pro client of the file (`Notify`, [notifications.md](notifications.md)), whose windows refresh at once.

## 9. Limits

- **Body size.** Request bodies above `--max-body-mb` (default 256 MB) are refused with HTTP 413 before they are read. The limit also covers FileMaker Pro's container uploads on the same port.
- **Before a login.** A body over 64 KB is refused at once, with the answer the missing login gets.
- **Encoding.** Chunked bodies are refused with 411; every client seen sends a length.
- **CORS.** No `OPTIONS` or CORS, as on FileMaker Server.

## 10. Not done yet

- The OAuth, Claris ID and external data source logins.
- Find criteria on a repetition past the first.
