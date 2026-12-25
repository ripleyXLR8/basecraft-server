// basecraft-server web admin console (ADM-05). Every figure and every
// action goes through the Admin API v2; the token lives in this tab's
// sessionStorage only. Text from the server is set with textContent.
"use strict";

const API = "/fmi/admin/api/v2";
const KEY = "basecraft-console-token";
let token = sessionStorage.getItem(KEY);
let tab = "dashboard";
let timer = null;
// The schedule whose edit form is shown (its id), or null.
let editing = null;
// The encrypted file whose password form is shown (its id), or null.
let unlocking = null;
// The hosted files of the last refresh, for the forms' file lists.
let lastFiles = [];

const $ = (s) => document.querySelector(s);

function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v === true) e.setAttribute(k, "");
    else if (v !== false && v != null) e.setAttribute(k, v);
  }
  for (const k of kids.flat()) e.append(k instanceof Node ? k : String(k ?? ""));
  return e;
}

function say(text, kind) {
  const m = $("#msg");
  m.setAttribute("role", kind === "error" ? "alert" : "status");
  m.textContent = text || "";
  m.className = kind || "";
}

async function api(method, path, body) {
  const opt = { method, headers: { Authorization: "Bearer " + token } };
  if (body !== undefined) {
    opt.headers["Content-Type"] = "application/json";
    opt.body = JSON.stringify(body);
  }
  const r = await fetch(API + path, opt);
  let j = {};
  try { j = await r.json(); } catch (_) { /* empty body */ }
  if (r.status === 401) {
    end();
    throw new Error("The session has ended: log in again");
  }
  if (!r.ok) {
    const m = (j.messages && j.messages[0]) || {};
    throw new Error(`${m.text || r.statusText} (code ${m.code ?? r.status})`);
  }
  return j.response || {};
}

// Runs an action, reports it, refreshes the view. `form`: the form it
// comes from, rebuilt empty once the action is done; after an error it
// keeps what was typed.
async function act(label, method, path, body, form) {
  say(label + "…");
  try {
    await api(method, path, body);
    // A long schedule goes on after the reply; its row tells how it ended.
    const run = path.startsWith("/schedules/") && body && body.status === "RUNNING";
    say(label + (run ? ": started" : ": done"), "ok");
    if (form) {
      delete form.dataset.dirty;
      if (form.dataset.form.startsWith("edit")) editing = null;
      if (form.dataset.form.startsWith("open")) unlocking = null;
    }
  } catch (e) {
    say(label + ": " + e.message, "error");
  }
  await refresh(true);
}

function sure(text) { return window.confirm(text); }

// Basic credentials as UTF-8, which btoa alone cannot encode.
function basic(user, pass) {
  let s = "";
  for (const b of new TextEncoder().encode(user + ":" + pass)) s += String.fromCharCode(b);
  return "Basic " + btoa(s);
}

async function login(ev) {
  ev.preventDefault();
  const f = ev.target;
  say("Logging in…");
  try {
    const r = await fetch(API + "/user/auth", {
      method: "POST",
      headers: { Authorization: basic(f.user.value, f.password.value) },
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || !j.response || !j.response.token) {
      const m = (j.messages && j.messages[0]) || {};
      throw new Error(m.text || r.statusText);
    }
    token = j.response.token;
    sessionStorage.setItem(KEY, token);
    f.password.value = "";
    say("");
    show();
  } catch (e) {
    say("Login refused: " + e.message, "error");
  }
}

async function logout() {
  if (token) {
    try { await fetch(API + "/user/auth/" + encodeURIComponent(token), { method: "DELETE" }); } catch (_) { /* gone anyway */ }
  }
  end();
  say("Logged out", "ok");
}

function end() {
  token = null;
  sessionStorage.removeItem(KEY);
  clearInterval(timer);
  timer = null;
  editing = unlocking = null;
  // Nothing of this session, typed or shown, stays for the next one.
  for (const s of document.querySelectorAll("main section")) s.replaceChildren();
  show();
}

function show() {
  const inside = !!token;
  $("#login").hidden = inside;
  $("#app").hidden = !inside;
  $("#refresh").hidden = !inside;
  $("#logout").hidden = !inside;
  if (inside) {
    refresh(true);
    // ponytail: polls every 15 s; push updates would need a new API.
    if (!timer) timer = setInterval(() => refresh(false), 15000);
  } else {
    $("#who").textContent = "";
  }
}

function pick(name) {
  tab = name;
  for (const b of document.querySelectorAll("nav button")) {
    b.classList.toggle("on", b.dataset.tab === name);
    if (b.dataset.tab === name) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  }
  for (const s of document.querySelectorAll("main section")) s.hidden = s.id !== name;
}

// ---- rendering helpers ----

function pill(text, cls) { return el("span", { class: "pill " + (cls || text) }, text); }

function table(heads, rows, empty) {
  if (!rows.length) return el("p", { class: "empty" }, empty);
  return el("table", {},
    el("thead", {}, el("tr", {}, heads.map((h) => el("th", { scope: "col" }, h)))),
    el("tbody", {}, rows.map((r) => el("tr", {}, r.map((c) =>
      el("td", c instanceof HTMLElement && c.dataset.acts ? { class: "acts" } : {}, c))))));
}

function acts(...buttons) {
  const s = el("span", {}, buttons.filter(Boolean));
  s.dataset.acts = "1";
  return s;
}

// `what`: the name of the row the button acts on, read out with its
// label; `row` tells the row apart from the others (its name by default).
function button(label, onclick, danger, what, row) {
  return el("button", {
    type: "button", class: danger ? "danger" : null, onclick,
    "aria-label": what ? `${label} ${what}` : null, "data-row": row ?? what ?? "",
  }, label);
}

function bytes(n) {
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i ? n.toFixed(1) : n) + " " + u[i];
}

// Whether the refresh being drawn was asked for (a button), not periodic.
let asked = false;

// Draws a view again. The periodic refresh leaves it alone while the
// focus is in one of its forms. A form with something typed in it is kept
// as it is, and the focus goes back to the same button, or else to the
// same row, or to the view's title.
function fill(id, ...kids) {
  const s = $("#" + id);
  const a = document.activeElement;
  const inside = a && s.contains(a);
  if (inside && a.form && !asked) return;
  const next = document.createDocumentFragment();
  next.append(...kids.flat());
  for (const old of s.querySelectorAll("form[data-dirty]")) {
    const same = [...next.querySelectorAll("form")].find((f) => f.dataset.form === old.dataset.form);
    if (same) same.replaceWith(old);
  }
  s.replaceChildren(next);
  if (!inside) return;
  if (a.isConnected) return a.focus();
  const row = a.dataset.row;
  const near = row ? [...s.querySelectorAll("button")].filter((b) => b.dataset.row === row) : [];
  const to = near.find((b) => b.textContent === a.textContent) || near[0] || s.querySelector("h1");
  if (to.tagName === "H1") to.tabIndex = -1;
  to.focus();
}

function failed(id, what, err) {
  fill(id, el("h1", {}, what), el("p", { class: "empty" }, err.message));
}

// When a schedule runs, in words (onceType, weeklyType or everyndaysType).
function when(s) {
  const t = s.onceType || s.weeklyType || s.everyndaysType || {};
  const [date, time] = (t.startTimeStamp || "").split("T");
  const at = " at " + (time || "").slice(0, 5);
  if (s.onceType) return "once on " + date + at;
  let w = s.weeklyType ? (t.daysOfTheWeek || []).join(", ")
    : t.dailyDays > 1 ? `every ${t.dailyDays} days` : "every day";
  w += at;
  const r = t.repeatTask;
  if (r) w += `, every ${r.repeatFrequency} ${r.repeatInterval === "HOURS" ? "h" : "min"} until ${(r.endTime || "").slice(0, 5)}`;
  return w;
}

// The files a task names: all, or the one of `resource` (a path).
function scope(t) {
  return t.resourceType === "SINGLE_DB" ? (t.resource || "").split(/[\\/:]/).pop() : "all files";
}

// When a schedule last ran (since the server started) and how it went.
function lastRun(s) {
  if (s.status === "RUNNING") return pill("running", "on");
  if (!s.lastRun) return "not yet";
  return [s.lastRun.replace("T", " ") + " ", s.lastError ? pill("failed", "off") : pill("ok", "on")];
}

// Today where the administrator is, YYYY-MM-DD (toISOString gives UTC's).
function today() {
  const d = new Date();
  const two = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}`;
}

// ---- views ----

// The refreshes started and those not answered yet.
let started = 0;
let waiting = 0;

// `now`: asked for, and drawn even if another is under way; the periodic
// one is skipped then.
async function refresh(now) {
  if (!token || (waiting && !now)) return;
  const mine = ++started;
  waiting++;
  try {
    await draw(mine, now);
  } finally {
    waiting--;
  }
}

async function draw(mine, now) {
  const get = (p) => api("GET", p);
  const [meta, status, dbs, cls, sch, gen, sec, dapi] = await Promise.allSettled([
    get("/server/metadata"), get("/server/status"), get("/databases"), get("/clients"),
    get("/schedules"), get("/server/config/general"), get("/server/config/security"), get("/fmdapi/config"),
  ]);
  // A later refresh has fresher figures.
  if (!token || mine !== started) return;
  asked = !!now;
  if (meta.status === "fulfilled") $("#who").textContent = `${meta.value.serverName} · ${meta.value.productName} ${meta.value.version}`;
  dashboard(meta, status, dbs, cls, sch);
  if (dbs.status === "fulfilled") lastFiles = dbs.value.databases || [];
  dbs.status === "fulfilled" ? files(dbs.value) : failed("files", "Files", dbs.reason);
  cls.status === "fulfilled" ? clients(cls.value) : failed("clients", "Clients", cls.reason);
  if (sch.status === "fulfilled") {
    schedules(sch.value.schedules || []);
    backups(sch.value.schedules || [], dbs.status === "fulfilled" ? dbs.value.databases : []);
  } else {
    failed("schedules", "Schedules", sch.reason);
    failed("backups", "Backups", sch.reason);
  }
  settings(gen, sec, dapi);
}

function dashboard(meta, status, dbs, cls, sch) {
  const v = (r) => (r.status === "fulfilled" ? r.value : null);
  const st = v(status) ? v(status).status : "?";
  const d = v(dbs), c = v(cls), s = v(sch);
  const tile = (n, l) => el("div", { class: "tile" }, el("div", { class: "n" }, n), el("div", { class: "l" }, l));
  const running = st === "RUNNING";
  fill("dashboard",
    el("h1", {}, "Server ", pill(st)),
    v(meta) ? el("p", { class: "note" }, `Server name ${v(meta).serverName}, id ${v(meta).serverID}`) : "",
    el("div", { class: "tiles" },
      tile(d ? `${d.openDBCount} / ${d.totalDBCount}` : "?", "files open"),
      tile(c ? c.clients.length : "?", "clients connected"),
      tile(s ? (s.schedules || []).filter((x) => x.enabled).length : "–", "schedules enabled")),
    el("h2", {}, "Server"),
    running
      ? button("Stop the server", () => sure("Stop the server? Every file closes and every client is disconnected.")
          && act("Stop", "PATCH", "/server/status", { status: "STOPPED" }), true)
      : button("Start the server", () => act("Start", "PATCH", "/server/status", { status: "RUNNING" })));
}

function files(r) {
  const fileAct = (f, status, label) => () => act(`${label} ${f.filename}`, "PATCH", "/databases/" + encodeURIComponent(f.id), { status });
  const rows = (r.databases || []).map((f) => [
    f.filename, [pill(f.status), f.isEncrypted ? " encrypted" : ""], f.clients, bytes(f.size), (f.enabledExtPrivileges || []).join(", "),
    acts(
      f.status === "CLOSED" && button("Open", f.isEncrypted && !f.hasSavedDecryptKey
        ? () => { unlocking = f.id; showForm("files"); }
        : fileAct(f, "OPENED", "Open"), false, f.filename),
      f.status === "NORMAL" && button("Pause", fileAct(f, "PAUSED", "Pause"), false, f.filename),
      f.status === "PAUSED" && button("Resume", fileAct(f, "RESUMED", "Resume"), false, f.filename),
      f.status !== "CLOSED" && button("Close", () => sure(`Close ${f.filename}? Its clients are disconnected.`)
        && fileAct(f, "CLOSED", "Close")(), true, f.filename),
      f.status === "CLOSED" && button("Remove", () => sure(`Remove ${f.filename} from hosting? It moves to the Removed_by_admin folder.`)
        && act(`Remove ${f.filename}`, "DELETE", "/databases/" + encodeURIComponent(f.id)), true, f.filename)),
  ]);
  const locked = (r.databases || []).find((f) => f.id === unlocking && f.status === "CLOSED");
  fill("files", el("h1", {}, "Files"),
    el("p", { class: "note" }, `${r.openDBCount} of ${r.totalDBCount} open`),
    table(["Name", "Status", "Clients", "Size", "Extended privileges", "Actions"], rows, "No hosted files"),
    locked ? [el("h2", {}, `Open ${locked.filename}`), unlockForm(locked)] : "");
}

// The encryption password of a closed file: sent once, never kept here.
function unlockForm(f) {
  const open = (ev) => {
    ev.preventDefault();
    const form = ev.target;
    const body = { status: "OPENED", key: form.key.value };
    if (form.save.checked) body.saveKey = true;
    form.key.value = "";
    act(`Open ${f.filename}`, "PATCH", "/databases/" + encodeURIComponent(f.id), body, form);
  };
  return el("form", { class: "inline", "data-form": "open " + f.id, onsubmit: open },
    el("label", {}, "Encryption password", el("input", { name: "key", type: "password", required: true, autocomplete: "off" })),
    f.decryptHint ? el("p", { class: "note" }, "Hint: " + f.decryptHint) : "",
    el("label", { class: "check" }, el("input", { name: "save", type: "checkbox" }), "Save the password on the server"),
    el("button", { type: "submit" }, "Open"),
    cancel(() => { unlocking = null; }));
}

// Shows the form just asked for in view `id`, ready to type in.
async function showForm(id) {
  pick(id);
  await refresh(true);
  const f = $(`#${id} form[data-form^="edit"], #${id} form[data-form^="open"]`);
  if (f) f.querySelector("input").focus();
}

// The Cancel button of a form: `forget` makes the next drawing leave it out.
function cancel(forget) {
  return button("Cancel", () => { forget(); refresh(true); });
}

function clients(r) {
  const rows = (r.clients || []).map((c) => [
    c.userName, c.computerName, c.ipaddress, c.appVersion, c.connectTime,
    (c.guestFiles || []).map((g) => `${g.filename} (${g.accountName})`).join(", "),
    acts(button("Disconnect", () => sure(`Disconnect ${c.userName}?`)
      && act(`Disconnect ${c.userName}`, "DELETE", "/clients/" + encodeURIComponent(c.id) + "?graceTime=0"), true, c.userName, c.id)),
  ]);
  fill("clients", el("h1", {}, "Clients"),
    table(["User", "Computer", "Address", "Version", "Connected", "Files", "Actions"], rows, "No client connected"));
}

function scheduleRow(s, extra) {
  const id = "/schedules/" + encodeURIComponent(s.id);
  return [
    s.name, ...extra, when(s), pill(s.enabled ? "on" : "off"),
    (s.nextRun || "none").replace("T", " ").slice(0, 16), lastRun(s),
    acts(
      button("Run now", () => act(`Run ${s.name}`, "PATCH", id, { status: "RUNNING" }), false, s.name),
      s.enabled
        ? button("Disable", () => act(`Disable ${s.name}`, "PATCH", id, { enabled: false }), false, s.name)
        : button("Enable", () => act(`Enable ${s.name}`, "PATCH", id, { enabled: true }), false, s.name),
      button("Edit", () => { editing = s.id; showForm("schedules"); }, false, s.name),
      button("Delete", () => sure(`Delete the schedule ${s.name}?`)
        && act(`Delete ${s.name}`, "DELETE", id), true, s.name)),
  ];
}

const DAYS = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];

// The timing object of a form: daily, weekly on the days ticked, or
// every N days; repeated every N minutes until a time when given.
function timing(f, date) {
  const start = `${date}T${f.time.value}:00`;
  const t = { startTimeStamp: start };
  const every = Number(f.every.value);
  if (every > 0) t.repeatTask = { repeatFrequency: every, repeatInterval: "MINUTES", endTime: `${f.until.value || "23:59"}:00` };
  const days = DAYS.filter((d) => f["d" + d].checked);
  if (days.length && days.length < 7) return { weeklyType: { ...t, daysOfTheWeek: days } };
  return { everyndaysType: { ...t, dailyDays: Math.max(1, Number(f.ndays.value) || 1) } };
}

// The time fields of a form, filled from schedule `s` (or defaults).
function timeFields(s) {
  const t = (s && (s.weeklyType || s.everyndaysType || s.onceType)) || {};
  const time = (t.startTimeStamp || "T02:00").split("T")[1].slice(0, 5);
  const r = t.repeatTask || {};
  const mins = r.repeatFrequency ? r.repeatFrequency * (r.repeatInterval === "HOURS" ? 60 : 1) : 0;
  const days = t.daysOfTheWeek || DAYS;
  return [
    el("label", {}, "Time", el("input", { name: "time", type: "time", value: time, required: true })),
    el("label", {}, "Every N days", el("input", { name: "ndays", type: "number", min: "1", max: "999", value: t.dailyDays || 1 })),
    DAYS.map((d) => el("label", { class: "check" },
      el("input", { name: "d" + d, type: "checkbox", checked: days.includes(d) }), d.slice(0, 1) + d.slice(1).toLowerCase())),
    el("label", {}, "Repeat every (min, 0: no)", el("input", { name: "every", type: "number", min: "0", max: "1440", value: mins })),
    el("label", {}, "Until", el("input", { name: "until", type: "time", value: (r.endTime || "23:59").slice(0, 5) })),
  ];
}

function editForm(s) {
  const date = ((s.weeklyType || s.everyndaysType || s.onceType || {}).startTimeStamp || "").split("T")[0]
    || today();
  const save = async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const body = { name: f.name.value, ...(s.onceType ? { onceType: { startTimeStamp: `${date}T${f.time.value}:00` } } : timing(f, date)) };
    await act(`Edit ${s.name}`, "PATCH", "/schedules/" + encodeURIComponent(s.id), body, f);
  };
  return el("form", { class: "inline", "data-form": "edit " + s.id, onsubmit: save },
    el("label", {}, "Name", el("input", { name: "name", value: s.name, required: true })),
    timeFields(s),
    el("button", { type: "submit" }, "Save"),
    cancel(() => { editing = null; }));
}

function schedules(list) {
  const kind = (s) => (s.backupType ? "Backup" : s.filemakerScriptType ? "Script"
    : s.verifyType ? "Verify" : s.messageType ? "Message" : s.systemScriptType ? "System script" : "Other");
  const what = (s) => s.filemakerScriptType
    ? `${s.filemakerScriptType.fmScriptName} in ${s.filemakerScriptType.resource}`
    : s.backupType ? scope(s.backupType)
    : s.verifyType ? scope(s.verifyType)
    : s.messageType ? s.messageType.messageText
    : s.systemScriptType ? s.systemScriptType.osScript : "";
  const kind2 = (s) => (s.scriptSequenceType ? "Script sequence" : kind(s));
  const what2 = (s) => (s.scriptSequenceType
    ? [s.scriptSequenceType.osScript, `${s.scriptSequenceType.fmScriptName} in ${s.scriptSequenceType.resource}`, s.scriptSequenceType.osScript2]
      .filter(Boolean).join(" → ")
    : what(s));
  const shown = list.find((s) => s.id === editing);
  fill("schedules", el("h1", {}, "Schedules"),
    table(["Name", "Kind", "Task", "When", "Enabled", "Next run", "Last run", "Actions"], list.map((s) => scheduleRow(s, [kind2(s), what2(s)])), "No schedule"),
    shown ? [el("h2", {}, `Edit ${shown.name}`), editForm(shown)] : "",
    el("h2", {}, "New script schedule"), scriptForm());
}

// A FileMaker script of a hosted file, run as an account: the password
// goes to the server once and is never shown again.
function scriptForm() {
  return el("form", { class: "inline", "data-form": "script", onsubmit: newScript },
    el("label", {}, "Name", el("input", { name: "name", required: true })),
    el("label", {}, "File", el("select", { name: "db", required: true },
      lastFiles.map((d) => el("option", { value: d.filename }, d.filename)))),
    el("label", {}, "Script", el("input", { name: "script", required: true })),
    el("label", {}, "Parameter", el("input", { name: "param" })),
    el("label", {}, "Account", el("input", { name: "account", required: true, autocomplete: "off" })),
    el("label", {}, "Password", el("input", { name: "password", type: "password", autocomplete: "new-password" })),
    el("label", {}, "Time limit (min)", el("input", { name: "limit", type: "number", min: "0", max: "1439", value: "0" })),
    el("label", { class: "check" }, el("input", { name: "abort", type: "checkbox" }), "Abort past it"),
    timeFields(null),
    el("button", { type: "submit" }, "Add script schedule"));
}

async function newScript(ev) {
  ev.preventDefault();
  const f = ev.target;
  const body = {
    name: f.name.value, enabled: true, ...timing(f, today()),
    filemakerScriptType: {
      resource: f.db.value, fmScriptName: f.script.value, fmScriptParam: f.param.value,
      fmScriptAccount: f.account.value, fmScriptPassword: f.password.value,
      timeout: Number(f.limit.value), autoAbort: f.abort.checked,
    },
  };
  f.password.value = "";
  await act(`New schedule ${f.name.value}`, "POST", "/schedules/filemakerscript", body, f);
}

function backups(list, dbs) {
  const rows = list.filter((s) => s.backupType).map((s) => scheduleRow(s, [
    scope(s.backupType),
    s.backupType.maxBackups || "all",
    s.backupType.backupTarget || "default folder",
    [s.backupType.verify && "verify", s.backupType.clone && "clone"].filter(Boolean).join(", "),
  ]));
  const form = el("form", { class: "inline", "data-form": "backup", onsubmit: newBackup },
    el("label", {}, "Name", el("input", { name: "name", required: true })),
    el("label", {}, "Time", el("input", { name: "time", type: "time", value: "02:00", required: true })),
    el("label", {}, "Keep", el("input", { name: "keep", type: "number", min: "1", value: "7", required: true })),
    el("label", {}, "File", el("select", { name: "db" },
      el("option", { value: "" }, "All files"), dbs.map((d) => el("option", { value: d.filename }, d.filename)))),
    el("label", { class: "check" }, el("input", { name: "verify", type: "checkbox" }), "Verify"),
    el("label", { class: "check" }, el("input", { name: "clone", type: "checkbox" }), "Clone"),
    el("button", { type: "submit" }, "Add backup schedule"));
  fill("backups", el("h1", {}, "Backups"),
    el("p", { class: "note" }, "Backups run from backup schedules. Run now starts one at once."),
    table(["Name", "Files", "Keep", "Folder", "Options", "When", "Enabled", "Next run", "Last run", "Actions"], rows, "No backup schedule"),
    el("h2", {}, "New daily backup"), form);
}

async function newBackup(ev) {
  ev.preventDefault();
  const f = ev.target;
  const backupType = { maxBackups: Number(f.keep.value), verify: f.verify.checked, clone: f.clone.checked };
  if (f.db.value) Object.assign(backupType, { resourceType: "SINGLE_DB", resource: f.db.value });
  else backupType.resourceType = "ALL_DB";
  await act(`New schedule ${f.name.value}`, "POST", "/schedules/backup", {
    name: f.name.value, enabled: true,
    everyndaysType: { startTimeStamp: `${today()}T${f.time.value}:00`, dailyDays: 1 }, backupType,
  }, f);
}

// The settings on the page and their names. Those with no effect in
// basecraft-server (cacheSize, autostart*, docs/admin/settings.md) are left
// out.
const SETTINGS = {
  maxFiles: "Hosted files, at most",
  maxProConnections: "FileMaker Pro clients, at most (0: no limit)",
  maxPSOS: "Server scripts at once, at most",
  openDatabasesOnStart: "Open the files when the server starts",
  onlyOpenLastOpenedDatabases: "Open only the files last open",
  useSchedules: "Run schedules at their times",
  requireSecureDB: "Open password-protected files only",
  denyGuestAndAutoLogin: "Deny guest and automatic login",
};

// A form of settings `r`: a number or a box each. `save` gets the changed
// ones and the form.
function settingsForm(name, r, save) {
  if (r.status !== "fulfilled") return el("p", { class: "empty" }, r.reason.message);
  const read = (i) => (i.type === "checkbox" ? i.checked : i.type === "number" ? Number(i.value) : i.value);
  const submit = (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const changed = {};
    for (const i of f.querySelectorAll("input")) {
      if (read(i) !== r.value[i.name]) changed[i.name] = read(i);
    }
    if (Object.keys(changed).length) save(changed, f);
    else say("Nothing changed");
  };
  return el("form", { class: "inline settings", "data-form": name, onsubmit: submit },
    Object.entries(r.value).filter(([k]) => SETTINGS[k]).map(([k, v]) => {
      const label = SETTINGS[k];
      return typeof v === "boolean"
        ? el("label", { class: "check" }, el("input", { name: k, type: "checkbox", checked: v }), label)
        : el("label", {}, label, el("input", typeof v === "number"
          ? { name: k, type: "number", min: "0", required: true, value: v } : { name: k, value: v }));
    }),
    el("button", { type: "submit" }, "Save"));
}

function settings(gen, sec, dapi) {
  const on = dapi.status === "fulfilled" && dapi.value.enabled;
  fill("settings", el("h1", {}, "Settings"),
    el("h2", {}, "General"),
    el("p", { class: "note" }, "The client limit, the server script limit and the schedules switch apply at once, the others when the server process next starts. The cache size and the autostart settings have no effect in basecraft-server and are not shown."),
    settingsForm("general", gen, (body, f) => act("General settings", "PATCH", "/server/config/general", body, f)),
    el("h2", {}, "Security"),
    el("p", { class: "note" }, "Files are checked against them when they are opened; guests are denied at once."),
    settingsForm("security", sec, (body, f) => act("Security settings", "PATCH", "/server/config/security", body, f)),
    el("h2", {}, "Data API ", pill(on ? "on" : "off")),
    dapi.status === "fulfilled"
      ? button(on ? "Turn the Data API off" : "Turn the Data API on",
          () => act("Data API", "PATCH", "/fmdapi/config", { enabled: !on }), on)
      : el("p", { class: "empty" }, dapi.reason.message));
}

// ---- start ----

$("#login").addEventListener("submit", login);
$("#logout").addEventListener("click", logout);
$("#refresh").addEventListener("click", () => refresh(true));
// A form is marked at the first change typed in it (see fill).
$("main").addEventListener("input", (ev) => { if (ev.target.form) ev.target.form.dataset.dirty = "1"; });
for (const b of document.querySelectorAll("nav button")) b.addEventListener("click", () => pick(b.dataset.tab));
pick(tab);
show();
