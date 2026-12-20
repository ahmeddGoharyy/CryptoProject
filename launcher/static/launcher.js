// Control panel page. Polls /api/status every 2 seconds and shows the CA and every user, with start/stop buttons.

"use strict";

const POLL_MS = 2000;
const $ = (id) => document.getElementById(id);

// Create an element with an optional class and text.
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

// Small pop-up message that disappears after 5 seconds.
function toast(title, message, error = false) {
  const node = el("div", error ? "toast err" : "toast");
  node.append(el("strong", "", title), el("span", "", message));
  $("toasts").append(node);
  setTimeout(() => node.remove(), 5000);
}

// Call the app server's API and turn an error answer into an Error with its detail text.
async function api(method, path, body) {
  try {
    const res = await fetch(path, {
      method,
      headers: body ? { "Content-Type": "application/json" } : undefined,
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const detail = Array.isArray(data.detail) ? data.detail.map((d) => d.msg).join("; ") : data.detail;
      throw new Error(detail || `${res.status} ${res.statusText}`);
    }
    return data;
  } catch (err) {
    throw err instanceof TypeError ? new Error("App server unreachable") : err;
  }
}

// Status label for a service: online, starting, exited or stopped.
function describe(svc) {
  if (svc.online) return { text: svc.process === "external" ? "External" : "Online", cls: "online" };
  if (svc.process === "running") return { text: "Starting", cls: "starting" };
  if (svc.process.startsWith("exited")) return { text: `Exited ${svc.process.slice(7)}`, cls: "error" };
  return { text: "Stopped", cls: "" };
}

function linkButton(label, href, enabled, primary = false) {
  const a = el("a", `btn sm${primary ? " primary" : ""}${enabled ? "" : " off"}`, label);
  a.href = href;
  a.target = "_blank";
  a.rel = "noopener";
  if (!enabled) a.setAttribute("aria-disabled", "true");
  return a;
}

function actionButton(label, cls, handler) {
  const b = el("button", `btn sm ${cls}`, label);
  b.type = "button";
  b.onclick = async () => {
    b.disabled = true;
    try {
      await handler();
    } catch (err) {
      toast(`${label} failed`, err.message, true);
    }
    refresh();
  };
  return b;
}

// A service started by hand outside the launcher ("external") cannot be stopped from here.
function startStop(svc, base) {
  if (svc.process === "external") return [];
  return [svc.process === "running"
    ? actionButton("Stop", "", () => api("POST", `${base}/stop`))
    : actionButton("Start", "", () => api("POST", `${base}/start`))];
}

// One row of the list: status dot, name, port, buttons, and the log if the process crashed.
function serviceItem(svc, name, actions) {
  const d = describe(svc);
  const li = el("li", "svc");
  const row = el("div", "svc-row");
  row.append(el("span", `dot ${d.cls}`), el("span", "svc-name", name), el("span", "svc-port", `:${svc.port}`),
             el("span", `svc-state ${d.cls}`, d.text));
  const bar = el("div", "svc-actions");
  bar.append(...actions);
  li.append(row, bar);
  if (svc.log) {
    const log = el("details", "log");
    log.append(el("summary", "", "Last log lines"), el("pre", "", svc.log));
    li.append(log);
  }
  return li;
}

function renderCA(ca, rootTrusted) {
  $("ca").replaceChildren(serviceItem(ca, "CA", [
    linkButton("Open ↗", `${ca.url}/`, ca.online, true),
    linkButton("API docs", `${ca.url}/docs`, ca.online),
    ...startStop(ca, "/api/ca"),
  ]));
  $("ca-root").textContent = rootTrusted
    ? "Root certificate installed in config/root_ca.crt"
    : "Root certificate not created yet. It is copied here after the CA's first run.";
  $("ca-root").classList.toggle("warn", !rootTrusted);
}

// The list of users, each with Open, Start/Stop and Remove.
function renderUsers(users) {
  $("user-count").textContent = users.length ? `${users.length}` : "";
  const list = $("users");
  list.replaceChildren();
  if (!users.length) {
    list.append(el("li", "empty", "No users yet. Add one above."));
    return;
  }
  for (const u of users) {
    const remove = actionButton("Remove", "quiet push", async () => {
      if (!confirm(`Remove ${u.name}? Its process is stopped and its enrollment token revoked. Keys in data/${u.name}/ are kept.`)) return;
      await api("DELETE", `/api/users/${encodeURIComponent(u.name)}`);
      toast("User removed", u.name);
    });
    list.append(serviceItem(u, u.name, [
      linkButton("Open ↗", `${u.url}/`, u.online, true),
      ...startStop(u, `/api/users/${encodeURIComponent(u.name)}`),
      remove,
    ]));
  }
}

// Put the real port numbers into the help text and diagram.
function fillPorts(s) {
  const first = s.first_user_port ?? s.ca.port + 1;
  const text = { app: `:${s.port}`, ca: `:${s.ca.port}`, users: `:${first}+` };
  for (const node of document.querySelectorAll("[data-port]")) {
    const key = node.dataset.port;
    node.textContent = key === "users" && node.tagName === "text" ? `:${first} and up` : text[key];
  }
}

let polling = false;
let lastStatus = "";
// One poll. The page is redrawn only when the status changed, so buttons keep their hover state.
async function refresh() {
  if (polling) return;
  polling = true;
  try {
    const s = await api("GET", "/api/status");
    $("conn").className = "conn on";
    $("conn").lastElementChild.textContent = "Connected";
    const key = JSON.stringify(s);
    if (key !== lastStatus) {
      lastStatus = key;
      renderCA(s.ca, s.root_cert_trusted);
      renderUsers(s.users);
      fillPorts(s);
    }
  } catch {
    $("conn").className = "conn off";
    $("conn").lastElementChild.textContent = "App server offline";
    lastStatus = "";
  } finally {
    polling = false;
  }
}

// Add-user form: the server writes the config and token and starts the instance.
$("add-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const input = $("new-name");
  const name = input.value.trim().toLowerCase();
  $("add-btn").disabled = true;
  $("add-error").hidden = true;
  try {
    const user = await api("POST", "/api/users", { name });
    input.value = "";
    toast("User added", `${user.name} is starting at ${user.url}`);
  } catch (err) {
    $("add-error").textContent = err.message;
    $("add-error").hidden = false;
  }
  $("add-btn").disabled = false;
  input.focus();
  refresh();
});

// Reset button: asks for confirmation, then the server deletes everything and starts a fresh CA.
$("reset-btn").addEventListener("click", async () => {
  if (!confirm("Reset everything?\n\nThis stops the CA and all users and permanently deletes every user, key, certificate and log on this machine. It can't be undone.")) return;
  const btn = $("reset-btn");
  btn.disabled = true;
  btn.textContent = "Resetting…";
  try {
    await api("POST", "/api/reset", { confirm: "reset" });
    toast("Reset done", "Everything was deleted. The CA is starting with a new key.");
  } catch (err) {
    toast("Reset failed", err.message, true);
  }
  btn.disabled = false;
  btn.textContent = "Reset everything";
  refresh();
});

refresh();
setInterval(refresh, POLL_MS);
