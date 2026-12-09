# Web admin console (ADM-05)

basecraft-server serves a small administration page at `https://<host>/admin-console` on the HTTPS port. Its look is its own. The page, its style sheet and its script are built into the binary; nothing is loaded from elsewhere.

## How it works

- The page keeps no data of its own. Every figure and every action is a call to the Admin API v2 ([admin-api.md](admin-api.md)) from the same origin, with the server administrator's bearer token.
- The login sends the administrator's name and password once, as the Admin API's `POST /user/auth` expects. The token is kept in the browser tab's session storage, and "Log out" ends it with `DELETE /user/auth/{token}`. A lapsed token (15 minutes unused) brings the login back.
- Over plain HTTP the console and the Admin API answer only the same machine: from another machine the page itself is refused (403), so a password is never typed into a clear-text page.
- The console's files are sent with `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`. Names from the server are shown as text, never as markup.
- The views refresh every 15 seconds and after each action.

## Views

| View | Admin API calls |
|---|---|
| Dashboard: server status, files open, clients, schedules enabled; stop and start the server | `GET /server/metadata`, `GET`, `PATCH /server/status` |
| Files: name, status, clients, size, extended privileges; open, pause, resume, close | `GET /databases`, `PATCH /databases/{id}` |
| Clients: user, computer, address, version, connection time, open files; disconnect at once | `GET /clients`, `DELETE /clients/{id}?graceTime=0` |
| Schedules: every schedule (backup, script, verify, message, system script) with what it runs and when; run now, enable, disable | `GET /schedules`, `PATCH /schedules/{id}` (`status`, `enabled`) |
| Backups: backup schedules (files, copies kept, folder, verify, clone); run now, enable, disable; new daily backup schedule | the same, and `POST /schedules/backup` |
| Settings: general and security settings, read only; Data API on or off | `GET /server/config/general`, `GET /server/config/security`, `GET`, `PATCH /fmdapi/config` |

Closing a file, disconnecting a client and stopping the server ask for confirmation first.

Not yet: removing a file, editing a schedule's time, creating script, verify, message or system-script schedules, changing the general settings and messages to clients from the page (the Admin API allows them).
