# FileMaker OData API (API-02)

OData v4 is FileMaker Server's second REST interface to hosted files, beside the Data API ([data-api.md](data-api.md)). Where the Data API works through layouts, OData works on the file's relationships graph: each table occurrence is an entity set, each relationship a navigation property. basecraft-server serves it on its HTTPS port, under `/fmi/odata/v4/`.

Sources: the public Claris documentation (Claris FileMaker OData API Guide) and the OData v4 standard. No FileMaker Server 26 reply has been recorded for OData yet: where the guide does not settle a detail, the choice made here is marked **(to verify)**.

## 1. Credentials

- Every request carries `Authorization: Basic …` with an account of the hosted file. There is no log-in call and no token: each request logs in again.
- The account's privilege set must have the extended privilege `fmodata` ("Access via OData").
- No credentials, a wrong password or an unknown file: 401 with `WWW-Authenticate: Basic`, error 212.
- A valid account whose set lacks `fmodata`: 403, error 9.
- The request then runs as that account, with its record and field privileges (reads included: fields it may not see are `null`, records it may not view are left out, `$orderby` on such a field gets 202, a script without access 9; the exact forms to verify), on the file's shared database; changes are saved and announced to FileMaker Pro clients, as Data API changes are.
- OAuth and Claris ID tokens are not supported.

## 2. URLs

`{db}` is the file name without `.fmp12`. Path segments are percent-decoded; a key is written in parentheses after the entity set's name.

| Method | Path after `/fmi/odata/v4` | What it does |
|---|---|---|
| GET | (none) | files the credentials can open, as `{name, kind, url}` (kind (to verify)) |
| GET | `/{db}` | service document: one `EntitySet` per table occurrence |
| GET | `/{db}/$metadata` | CSDL of every entity set: XML, or JSON with `$format=json` (§3.1) |
| GET | `/{db}/{set}` | records, with the query options of §4 |
| PATCH | `/{db}/{set}?$filter=…` | edit every record the filter keeps; 204 (§4.1) |
| DELETE | `/{db}/{set}?$filter=…` | delete every record the filter keeps; 204 (§4.1) |
| GET | `/{db}/{set}/$count` | the number of records (after `$filter`), as plain text |
| POST | `/{db}/{set}` | create a record; 201, the record, and `Location`. When the account may not view the record it made, its fields are `null` and there is no `Location` (to verify) |
| GET | `/{db}/{set}({key})` | one record, with its `ETag`; 304 when `If-None-Match` names it (§11) |
| PATCH | `/{db}/{set}({key})` | edit a record; 204, or 200 and the record with `Prefer: return=representation`; 412 when `If-Match` does not name it (§11) |
| DELETE | `/{db}/{set}({key})` | delete a record; 204; 412 when `If-Match` does not name it (§11) |
| GET | `/{db}/{set}({key})/{field}` | one value, as `{"value": …}` |
| GET | `/{db}/{set}({key})/{field}/$value` | the raw value: text, or a container's file |
| PATCH | `/{db}/{set}({key})/{field}` | a container's file as the body (§3.2); 204. `PUT` and `…/$value` are taken too |
| GET | `/{db}/{set}({key})/{nav}` | the related records of a navigation property |
| POST | `/{db}/Script.{name}` | run a script (§6) |
| POST | `/{db}/$batch` | several requests in one (§7) |
| POST | `/{db}/FileMaker_Tables` | create a table (§10) |
| PATCH | `/{db}/FileMaker_Tables/{table}` | add fields (§10) |
| DELETE | `/{db}/FileMaker_Tables/{table}` | delete a table (§10) |
| DELETE | `/{db}/FileMaker_Tables/{table}/{field}` | delete a field (§10) |
| POST | `/{db}/FileMaker_Indexes/{table}` | index a field (§10) |
| DELETE | `/{db}/FileMaker_Indexes/{table}/{field}` | remove a field's index (§10) |

## 3. The model

**Entity sets.** One per table occurrence, named like it; its entity type has the same name and the base table's fields as properties.

**Types.**

| FileMaker | OData | JSON form |
|---|---|---|
| Text | `Edm.String` | string |
| Number | `Edm.Decimal` | number |
| Date | `Edm.Date` | `"2026-03-04"` |
| Time | `Edm.TimeOfDay` | `"13:05:09"` |
| Timestamp | `Edm.DateTimeOffset` | `"2026-03-04T13:05:09Z"` (the stored time, marked UTC (to verify)) |
| Container | `Edm.Stream` | `{field}@odata.mediaReadLink` pointing at `…/{field}/$value` |

Calculation and summary fields have the type of their result. An empty value is `null` (to verify against FileMaker Server, which may give `""` for text).

**Keys.** The key is the first field validated both "unique" and "not empty"; without one, the record id `ROWID`. Text keys are quoted: `Orders('A1')`; numbers are not: `Contacts(2)`. `{set}(Field=value)` looks a record up by any field.

**System properties.** `ROWID` (record id) and `ROWMODID` (modification count) are declared in `$metadata`, may be used in `$select`, `$filter` and `$orderby`, and are returned only when selected.

**Navigation properties.** One per relationship touching the occurrence, named after the occurrence at the other end, always a collection.

**FileMaker annotations.** The public Claris documentation ("Get metadata") lists the annotations FileMaker adds to `$metadata`, under the namespace `com.filemaker.odata`. basecraft-server writes, in XML as `<Annotation Term="com.filemaker.odata.{term}" Bool="true"/>` (`String="…"`, `Int="…"`) inside the element, in JSON as `"@com.filemaker.odata.{term}": value` in the member:

| Term | On | Value |
|---|---|---|
| `FieldID` | every field | `"FMFID:{field id}"` |
| `AutoGenerated` | a field with an auto-entered serial number or creation/modification value | `true` |
| `Index` | a field indexed (minimal or all) | `true` |
| `VersionID` | a field auto-entering the modification timestamp | `true` |
| `Global` | a global field | `true` |
| `Calculation`, `Summary` | a calculation, a summary field | `true` |
| `Computed` | a calculation or summary field, or one with an auto-entered calculation or lookup | `true` |
| `MaxRepetitions` | a field with more than one repetition | the number of repetitions |
| `FMComment` | a field with a comment | the comment |
| `TableID` | every entity type | `"FMTID:{table id}"` |
| `BestRowID`, `RowVersion` | every entity type | `"ROWID"`, `"ROWMODID"` |
| `EnumType` | a field validated by "member of value list" | `"com.filemaker.odata.{database}.{value list}"` |
| `ScriptID` | every script (an `Action`, see below) | `"FMSID:{script id}"` |

Flags are written only when true. Each entity set also carries the OData annotation `Org.OData.Core.V1.OptimisticConcurrency` naming `ROWMODID` (the property its ETags come from, §11), with an `edmx:Reference` (`$Reference` in JSON) to the Core vocabulary. Each value list is declared as an `EnumType` named after it (in JSON a member with `$Kind` `"EnumType"`), its custom values as members numbered from 0; a list of field values has no members, since they change with the records. Each script (folders and separators left out) is declared as an `Action` named after it with one `scriptParameterValue` parameter (`Edm.String`) and the `ScriptID` annotation; it is still run with `POST /{db}/Script.{name}` (§6). A value list, script or custom value is declared only when its name is a CSDL `SimpleIdentifier` (a letter or `_`, then letters, digits or `_`) not already used by an entity type, the container or an earlier declaration (within its list, for a value); the others are left out of both the XML and the JSON forms, so that "Extra Large", "1", a script with a space in its name or a second script of the same name do not make the whole document unreadable for strict OData clients. The values kept are numbered from 0 in order. Not written: `ExternalSecurePath` (the per-field folder of secure storage is not read from the file), `AIAnnotation` (the field's AI annotation is not read from the file either), and table comments. (Also to verify: whether FileMaker writes value lists assigned on a layout, not by validation, and the exact form of `EnumType`.) (To verify against FileMaker Server's replies: the exact form of the `FMFID:`/`FMTID:` values, on which element `BestRowID` and `RowVersion` go, and whether false flags are written.)

### 3.1 `$metadata` in JSON

`$metadata?$format=json` (or a request whose `Accept` asks for JSON and not XML) answers the same model in the CSDL JSON form of OData 4.01: `$Version` `"4.01"`, `$EntityContainer` `"{db}.{db}"` (`{db}_Container` when an entity set is named `{db}`, so the type and the container do not share a key; the XML form uses the same name), and under the namespace `{db}` one member per entity type (`$Kind` `EntityType`, `$Key`, one member per property with `$Type`, `$Nullable` false on the key, navigation properties with `$Kind` `NavigationProperty`, `$Type` and `$Collection`) and the container (`$Kind` `EntityContainer`, one member per entity set with `$Collection`, `$Type` and `$NavigationPropertyBinding`). The FileMaker annotations of §3 are written in both forms.

### 3.2 Writing containers

Public Claris documentation:
- **In a JSON body** (create or edit): the container's value is its file in base64, with `{field}@com.filemaker.odata.Filename` for its name and `{field}@com.filemaker.odata.ContentType` for its type. Without a name, the file is named after the field with an extension from the content type, or else from the file's first octets (PNG, JPEG, GIF, PDF, TIFF, BMP; `.bin` otherwise). `null` empties the container. Data that is not base64 gets 400, error 960.
- **As the body**: `PATCH /{db}/{set}({key})/{field}` with the file's octets, its type in `Content-Type` and its name in `Content-Disposition` (`inline; filename=photo.png`).
- A repetition of a container cannot be written (400); `Field[2]` writes repetition 2 of other fields, 400 past the field's count (to verify).
- A calculation or summary field is never written, as JSON or as a file: 403, error 201 (to verify).
- A field set to external storage gets its file next to the hosted file, as Data API uploads do ([containers.md](containers.md)).

## 4. Query options

| Option | Form | Notes |
|---|---|---|
| `$filter` | an expression (§5) | records for which it is true |
| `$search` | `ada OR "New York"` | records matching the search (§5.1) |
| `$select` | `Name,City` | properties returned; `*` all |
| `$orderby` | `Age desc,Name` | FileMaker's sort order for fields; `ROWID`/`ROWMODID` only as the single key |
| `$top`, `$skip` | numbers | applied after the filter and the sort |
| `$count` | `true` | adds `@odata.count`, the count before `$top` and `$skip` |
| `$expand` | `Orders($select=Item;$filter=…;$top=2)` | embeds related records; the options in parentheses, separated by `;`, apply to them, `$expand` included |

Unknown options are ignored; `$format` only chooses between XML and JSON for `$metadata` (§3.1). JSON is returned otherwise.

### 4.1 Updates and deletions by filter

`PATCH /{db}/{set}?$filter=…` writes the request body into every record the filter keeps, one after the other, each validated as a single update is; `DELETE /{db}/{set}?$filter=…` deletes them (public Claris documentation: "by specifying `$filter` criteria"). Both answer 204 without a body. Without `$filter` the request gets 400, error 960, so that a mistake never changes a whole table. A refused record (privileges, validation, a record a FileMaker Pro client is editing) stops the request and nothing it changed is saved. The status and body FileMaker Server gives are to verify.

## 5. `$filter`

- Comparisons `eq`, `ne`, `gt`, `ge`, `lt`, `le`; `and`, `or`, `not`; parentheses.
- Arithmetic (OData v4): `add`, `sub`, `mul`, `div` (and `divby`), `mod`. `mul`, `div`, `mod` bind more than `add`, `sub`, which bind more than the comparisons. On numbers (a text holding a number counts as one): fields are `Edm.Decimal`, so `div` does not truncate; any other operand, or a division by zero, gives `null`.
- Date and duration arithmetic (OData v4): `duration'P1DT2H30M'` literals (`[-]P[nD][T[nH][nM][n.nS]]`; years and months refused, as `Edm.Duration` counts days and time only; a text holding such a duration also counts as one). A date plus or minus a duration gives a date (whole days), a timestamp plus or minus a duration a timestamp in UTC (`Z`, offsets in literals applied); a date or timestamp minus another a duration; durations add and subtract, multiply by a number, divide by a number (by 0: `null`). Durations compare as lengths of time and are written `P1DT2H0M0S`.
- Functions (OData v4 canonical functions):
  - text: `contains`, `startswith`, `endswith`, `concat` (two arguments), `indexof` (0-based, -1 when absent), `substring(s, start)` and `substring(s, start, length)` (0-based), `tolower`, `toupper`, `trim`, `length`;
  - numbers: `round` (half away from zero), `floor`, `ceiling`;
  - dates and times: `year`, `month`, `day` (of a date or timestamp), `hour`, `minute`, `second` (of a time or timestamp, whole seconds), `date`, `time` (the date or time of a timestamp), `now()` (the server's current timestamp, written like stored timestamps: local time marked `Z` (to verify)).
  
  Function names are case-insensitive. A function whose argument is `null` or of the wrong kind gives `null` (`false` for `contains`, `startswith`, `endswith`). Not supported: `fractionalseconds`, `totaloffsetminutes`, `totalseconds`, `maxdatetime`, `mindatetime`, `cast`, `isof`, `matchesPattern`, the geo functions (400, error 960); the public Claris documentation lists `fractionalseconds`, `isof` and the geo functions as unsupported by FileMaker Server too.
- Literals: `'text'` (a quote doubled inside), numbers, `true`, `false`, `null`, and unquoted dates `2026-03-04`, times `13:05:09` and timestamps `2026-03-04T13:05:09Z`.
- Field names are bare words, or in double quotes when they hold spaces.
- Numbers compare as numbers; text compares character by character and is case-sensitive, as in the OData standard (to verify: FileMaker Server's own comparisons may ignore case). Dates, times and timestamps compare through their ISO text.
- `x eq null` is true for an empty value; any other comparison with `null` is false.
- Lambda operators over a navigation property (OData v4): `Orders/any(o: o/Item eq 'Pen')` is true when a related record satisfies the condition, `Orders/all(o: startswith(o/Code,'A'))` when every one does (true when there is none); `Orders/any()` when there is at least one related record. Inside the condition, fields are written `variable/Field`, and `$it/Field` names a field of the entity; bare names are refused there (400, error 960). Lambdas nest: `Orders/any(o: o/Lines/any(l: l/Qty gt o/Min))`, the inner condition seeing the variables of the lambdas around it; a variable may not reuse an outer one's name (400, error 960). The public Claris documentation lists `any` and `all` as unsupported by FileMaker Server: what FileMaker Server 26 answers to them is to verify.
- An unknown field gives 400, error 102; a malformed expression 400, error 960.

### 5.1 `$search`

OData v4 free-text search; the standard leaves the matching to the service. basecraft-server: a term matches a record when one of its fields (every field of the table, numbers, dates and container file names as their text) contains it, case ignored. Terms are words or `"phrases"` in double quotes; `NOT` binds most, then `AND` (or a plain space), then `OR`; parentheses group. `$search` combines with `$filter` (both must hold), `$count`, `$orderby`, `$top`, `$skip` and works inside `$expand`. A malformed search gets 400, error 960. The public Claris documentation lists `$search` as not supported by FileMaker Server: FileMaker Server may refuse it (to verify).

## 6. Scripts

`POST /{db}/Script.{name}` with an optional body `{"scriptParameterValue": …}` runs the script on the file's first layout, with every record of its table found, and answers:

```json
{"scriptResult": {"code": 0, "resultParameter": "…"}}
```

`code` is the script's last error; `resultParameter` is the Exit Script result, left out when empty. An unknown script gives 404, error 104. Steps not supported on FileMaker Server return error 3, as with Perform Script on Server ([scripts.md](scripts.md)).

## 7. `$batch`

The request is `multipart/mixed`. Each part is `application/http` holding one request: a request line whose URL is relative to the service root (`Contacts(1)`), an absolute path or a full URL, its headers, a blank line and its body. A part may itself be a `multipart/mixed` change set.

- Each request outside a change set is answered in turn with the batch's credentials, as if sent alone; a `$batch` inside a batch is refused.
- The reply is `multipart/mixed`; each part holds `HTTP/1.1 {status}`, the headers and the body of one answer, with the request's `Content-ID` echoed.
- **Change sets are atomic** (OData v4, all or nothing; the public Claris documentation calls them "atomic operations"). Their requests must change entities of one file (`POST`, `PATCH`, `PUT`, `DELETE` on an entity set or an entity; not scripts nor schema changes: 400). They run one after the other in a single transaction on the file's shared database, and are saved together at the end. When one of them fails, nothing any of them did is kept, and the batch holds that request's error in place of the change set. When they all succeed, the answers come as a change set (`multipart/mixed` inside the batch). A record that a FileMaker Pro client is editing makes the whole change set fail with 409, error 301.
- A request in a change set cannot refer to a record created earlier in it with `$<Content-ID>` (public Claris documentation).

## 8. Errors

Errors are OData error objects carrying FileMaker's error code and text:

```json
{"error": {"code": "101", "message": "Record is missing"}}
```

| HTTP | FileMaker codes |
|---|---|
| 400 | 102 field missing, 960 bad parameter, 500–509 validation |
| 401 | 212 credentials |
| 403 | 9 no `fmodata`, 200 record access denied, 201 field cannot be modified |
| 404 | 3 unknown path, 101 record, 104 script, 106 table occurrence, 802 file |
| 409 | 301 record in use |
| 412 | 306 the record changed since its ETag (§11) |
| 500 | anything else |

The codes are FileMaker's; the HTTP statuses are chosen here (to verify).

## 9. Not yet

- The canonical functions listed as not supported in §5.
- The annotations of §3 not written (`ExternalSecurePath`, `AIAnnotation`, table comments).
- External secure storage for a new container field (`externalSecurePath` is ignored: the field stores its files in the database).
- Turning OData on and off through the Admin API (`/fmodata/config`).

## 10. Schema changes

From the public Claris documentation ("Modify schema"). The account needs full access (403, error 9 otherwise). Each call edits the hosted file with BaseCraft's schema editor, rewrites it at once and loads it again for the APIs; FileMaker Pro clients of the file are then told the structure changed, as after a schema edit of their own ([schema.md](schema.md) §1): the catalogues `[3].[16]`, `[3].[17]` and the table's `[T].[3]` announced, then the schema lock `[8]` (whether FileMaker Pro reads these again as it does after another client's edit is to verify). While a FileMaker Pro client holds the schema lock (Manage Database open), the call gets 409, error 301.

| Call | Body | basecraft-server |
|---|---|---|
| `POST FileMaker_Tables` | `{"tableName": "Company", "fields": [field, …]}` | a table, its occurrence and layout (named like it), then the fields; 200 with the body's `tableName` and `fields`. A name already used: 400 |
| `PATCH FileMaker_Tables/{table}` | `{"fields": [field, …]}` | adds the fields; 200 with `tableName` and `fields`. All or nothing here, where the documentation says FileMaker Server adds the fields it can |
| `DELETE FileMaker_Tables/{table}` | — | deletes the table, its records and its occurrences; 204 |
| `DELETE FileMaker_Tables/{table}/{field}` | — | deletes the field and its values; 204 |
| `POST FileMaker_Indexes/{table}` | `{"indexName": "State"}` (a field name) | indexing "All" for the field, its index built at once; 200 with `indexName` |
| `DELETE FileMaker_Indexes/{table}/{field}` | — | indexing "None", and "create indexes as needed" off so a find does not build it again; 204 |

`{table}` is a table name or a table id; `{field}` a field name or a field id. An unknown table gets 404, error 106; an unknown field 400, error 102. A deletion is refused with 409, error 301, while a client holds a lock in the table (a record being edited). The HTTP statuses and bodies FileMaker Server answers are to verify.

A field definition:

| Member | Meaning |
|---|---|
| `name` | required |
| `type` | `NUMERIC`, `DECIMAL`, `INT` (number); `DATE`; `TIME`; `TIMESTAMP`; `VARCHAR`, `CHARACTER VARYING` (text); `BLOB`, `VARBINARY`, `LONGVARBINARY`, `BINARY VARYING` (container). Case is ignored. `(n)` after a text type sets the validation "maximum number of characters" to n; `[n]` after any type gives n repetitions |
| `primary` | validation "unique" and "not empty" |
| `unique` | validation "unique" |
| `nullable` | `false`: validation "not empty" |
| `global` | global storage |
| `default` | auto-enter on creation: `USER`, `USERNAME`, `CURRENT_USER` (account name), `CURRENT_DATE`, `CURDATE`, `CURRENT_TIME`, `CURTIME`, `CURRENT_TIMESTAMP`, `CURTIMESTAMP` (`NULL`: timestamp, as the documentation says). Any other value: 400 |
| `externalSecurePath` | ignored (§9) |

A field that is not valid makes the whole call fail with 400, error 960, and the file is left as it was.

## 11. ETags

From the OData v4 standard (OData-Protocol §11.4.1); the public Claris documentation does not describe them, and FileMaker Server's own ETags are to verify. A record's ETag is its modification count `ROWMODID` as a weak tag, `W/"3"`.

- Every entity in a reply carries `@odata.etag`; a single entity (GET, POST, PATCH with `Prefer: return=representation`) also comes with the `ETag` header.
- `If-None-Match` on `GET /{set}({key})`: when it names the record's tag (or is `*`), 304 without a body, with `ETag`. On a PATCH, PUT or DELETE, a matching `If-None-Match` gets 412.
- `If-Match` on `PATCH`, `PUT` or `DELETE /{set}({key})` (and on a container write): when it names neither the record's tag nor `*`, the request gets 412 with error 306 ("Record modification ID does not match") and changes nothing. Tags compare weakly (`W/` ignored); a list separated by commas matches when one of them does.
- Requests without these headers are not checked. Updates and deletions by `$filter` (§4.1) ignore them.
