# FileMaker OData API (API-02)

OData v4 is FileMaker Server's second REST interface to hosted files, beside the Data API ([data-api.md](data-api.md)). Where the Data API works through layouts, OData works on the file's relationships graph: each table occurrence is an entity set, each relationship a navigation property. basecraft-server serves it on its HTTPS port, under `/fmi/odata/v4/`.

Sources: the public Claris documentation (Claris FileMaker OData API Guide) and the OData v4 standard. No FileMaker Server 26 reply has been recorded for OData yet: where the guide does not settle a detail, the choice made here is marked **(to verify)**.

## 1. Credentials

- Every request carries `Authorization: Basic …` with an account of the hosted file. There is no log-in call and no token: each request logs in again.
- The account's privilege set must have the extended privilege `fmodata` ("Access via OData").
- No credentials, a wrong password or an unknown file: 401 with `WWW-Authenticate: Basic`, error 212.
- A valid account whose set lacks `fmodata`: 403, error 9.
- The request then runs as that account, with its record and field privileges, on the file's shared database; changes are saved and announced to FileMaker Pro clients, as Data API changes are.
- OAuth and Claris ID tokens are not supported.

## 2. URLs

`{db}` is the file name without `.fmp12`. Path segments are percent-decoded; a key is written in parentheses after the entity set's name.

| Method | Path after `/fmi/odata/v4` | What it does |
|---|---|---|
| GET | (none) | files the credentials can open, as `{name, kind, url}` (kind (to verify)) |
| GET | `/{db}` | service document: one `EntitySet` per table occurrence |
| GET | `/{db}/$metadata` | CSDL (XML) of every entity set |
| GET | `/{db}/{set}` | records, with the query options of §4 |
| GET | `/{db}/{set}/$count` | the number of records (after `$filter`), as plain text |
| POST | `/{db}/{set}` | create a record; 201, the record, and `Location` |
| GET | `/{db}/{set}({key})` | one record |
| PATCH | `/{db}/{set}({key})` | edit a record; 204, or 200 and the record with `Prefer: return=representation` |
| DELETE | `/{db}/{set}({key})` | delete a record; 204 |
| GET | `/{db}/{set}({key})/{field}` | one value, as `{"value": …}` |
| GET | `/{db}/{set}({key})/{field}/$value` | the raw value: text, or a container's file |
| GET | `/{db}/{set}({key})/{nav}` | the related records of a navigation property |
| POST | `/{db}/Script.{name}` | run a script (§6) |
| POST | `/{db}/$batch` | several requests in one (§7) |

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

## 4. Query options

| Option | Form | Notes |
|---|---|---|
| `$filter` | an expression (§5) | records for which it is true |
| `$select` | `Name,City` | properties returned; `*` all |
| `$orderby` | `Age desc,Name` | FileMaker's sort order for fields; `ROWID`/`ROWMODID` only as the single key |
| `$top`, `$skip` | numbers | applied after the filter and the sort |
| `$count` | `true` | adds `@odata.count`, the count before `$top` and `$skip` |
| `$expand` | `Orders($select=Item;$filter=…;$top=2)` | embeds related records; the options in parentheses, separated by `;`, apply to them, `$expand` included |

Unknown options and `$format` are ignored; JSON is always returned, except for `$metadata` (XML).

## 5. `$filter`

- Comparisons `eq`, `ne`, `gt`, `ge`, `lt`, `le`; `and`, `or`, `not`; parentheses.
- Functions `contains`, `startswith`, `endswith` (two arguments), `tolower`, `toupper`, `trim`, `length`.
- Literals: `'text'` (a quote doubled inside), numbers, `true`, `false`, `null`, and unquoted dates `2026-03-04`, times `13:05:09` and timestamps `2026-03-04T13:05:09Z`.
- Field names are bare words, or in double quotes when they hold spaces.
- Numbers compare as numbers; text compares character by character and is case-sensitive, as in the OData standard (to verify: FileMaker Server's own comparisons may ignore case). Dates, times and timestamps compare through their ISO text.
- `x eq null` is true for an empty value; any other comparison with `null` is false.
- An unknown field gives 400, error 102; a malformed expression 400, error 960.

## 6. Scripts

`POST /{db}/Script.{name}` with an optional body `{"scriptParameterValue": …}` runs the script on the file's first layout, with every record of its table found, and answers:

```json
{"scriptResult": {"code": 0, "resultParameter": "…"}}
```

`code` is the script's last error; `resultParameter` is the Exit Script result, left out when empty. An unknown script gives 404, error 104. Steps not supported on FileMaker Server return error 3, as with Perform Script on Server ([scripts.md](scripts.md)).

## 7. `$batch`

The request is `multipart/mixed`. Each part is `application/http` holding one request: a request line whose URL is relative to the service root (`Contacts(1)`), an absolute path or a full URL, its headers, a blank line and its body. A part may itself be a `multipart/mixed` change set.

- Each request is answered in turn with the batch's credentials, as if sent alone; a `$batch` inside a batch is refused.
- The reply is `multipart/mixed`; each part holds `HTTP/1.1 {status}`, the headers and the body of one answer, with the request's `Content-ID` echoed. Change sets are answered as change sets.
- Change sets are not atomic here: each request commits on its own (to verify: the OData standard asks for all or nothing).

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
| 500 | anything else |

The codes are FileMaker's; the HTTP statuses are chosen here (to verify).

## 9. Not yet

- Schema changes through OData (creating tables and fields).
- Writing containers (base64 in the body) and updates or deletions by `$filter`.
- Arithmetic operators and the date functions of `$filter`; `any`/`all` over navigation properties.
- The JSON form of `$metadata`; `$search`; ETags.
- Turning OData on and off through the Admin API (`/fmodata/config`).
