# Web admin console (ADM-05)

basecraft-server serves a small administration page at `https://<host>/admin-console` on the HTTPS port. Its look is its own. The page, its style sheet and its script are built into the binary; nothing is loaded from elsewhere.

## How it works

- The page keeps no data of its own. Every figure and every action is a call to the Admin API v2 ([admin-api.md](admin-api.md)) from the same origin, with the server administrator's bearer token.
- The login sends the administrator's name and password once, as the Admin API's `POST /user/auth` expects. The token is kept in the browser tab's session storage, and "Log out" ends it with `DELETE /user/auth/{token}`. A lapsed token (15 minutes unused) brings the login back.
- Over plain HTTP the console and the Admin API answer only the same machine: from another machine the page itself is refused (403), so a password is never typed into a clear-text page.
- The console's files are sent with `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`. Names from the server are shown as text, never as markup.
- The views refresh every 15 seconds and after each action; a refresh is skipped while the previous one is not answered. What is typed in a form stays until it is sent with success or cancelled (passwords are emptied as soon as they are sent), and the keyboard focus stays on the same button or row.
- For the keyboard and screen readers: each row's buttons name their file, client or schedule, the current view is marked `aria-current`, results are announced (errors as an alert) and stay visible at the top of the page.

## Views

| View | Admin API calls |
|---|---|
| Dashboard: server status, files open, clients, schedules enabled; stop and start the server | `GET /server/metadata`, `GET`, `PATCH /server/status` |
| Files: name, status, clients, size, extended privileges; open, pause, resume, close; remove a closed file (it moves to `Removed_by_admin/`) | `GET /databases`, `PATCH`, `DELETE /databases/{id}` |
| Clients: user, computer, address, version, connection time, open files; disconnect at once | `GET /clients`, `DELETE /clients/{id}?graceTime=0` |
| Schedules: every schedule (backup, script, script sequence, verify, message, system script) with what it runs, when, its next run, its last run and result; run now, enable, disable, delete; edit a schedule's name and time (time of day, every N days or days of the week, repeat every N minutes until a time); new script schedule (file, script, parameter, account and password, time limit, time) | `GET /schedules`, `PATCH /schedules/{id}` (`status`, `enabled`, `name`, timing object), `DELETE /schedules/{id}`, `POST /schedules/filemakerscript` |
| Backups: backup schedules (files, copies kept, folder, verify, clone); run now, enable, disable; new daily backup schedule | the same, and `POST /schedules/backup` |
| Settings: general (without those that have no effect, [settings.md](settings.md)) and security settings, changed with their Save button; Data API on or off | `GET`, `PATCH /server/config/general`, `GET`, `PATCH /server/config/security`, `GET`, `PATCH /fmdapi/config` |

Closing or removing a file, disconnecting a client, deleting a schedule and stopping the server ask for confirmation first. A script schedule's password is sent once, in the creation call, and the field is emptied; the Admin API never returns it.

A test (`tests/console.rs`, `console_calls_exist_in_admin_api`) reads the served script, lists every Admin API call it makes (method and path) and sends each one to the router with made-up ids, checking that none gets the "not supported" reply; adding a button whose call the Admin API lacks fails it.

An encrypted file without a saved password asks for it when it is opened, with the file's hint; the password can be saved on the server.

Not yet: creating verify, message, system-script and script-sequence schedules, editing a schedule's task and messages to clients from the page (the Admin API allows them).
