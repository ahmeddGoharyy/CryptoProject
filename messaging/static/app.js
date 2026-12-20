// Chat page of one instance. Polls GET /ui/state every second and shows the certificate, peers, chat and crypto steps.

"use strict";

// Crypto step categories, as sent by common.steps.emit on the server.
const CATEGORIES = ["KEYGEN", "CERT", "HANDSHAKE", "ENCRYPT", "DECRYPT", "HMAC", "ERROR"];
const CERT_STATES = {
  VALID: ["Valid", "ok"],
  PENDING: ["Pending", "warn"],
  EXPIRED: ["Expired", "bad"],
  REVOKED: ["Revoked", "bad"],
  NONE: ["No certificate", "bad"],
};
const FILTER_LABELS = {
  ALL: "All", KEYGEN: "Keygen", CERT: "Cert", HANDSHAKE: "Handshake",
  ENCRYPT: "Encrypt", DECRYPT: "Decrypt", HMAC: "HMAC", ERROR: "Errors",
};
const KEX_NAMES ={ DH: "Diffie-Hellman", RSA: "RSA" };
// Short explanations shown under the key exchange and cipher mode choices.
const HINTS = {
  DH: "Both sides create a fresh Diffie-Hellman value and sign it with their RSA key. The session keys come from the shared secret.",
  RSA: "You create the session keys and send them encrypted with the peer's RSA public key from their certificate, signed with your key.",
  CBC: "Cipher block chaining. Each block depends on the previous one; the message is padded with PKCS#7.",
  CFB: "Cipher feedback. Turns AES into a stream cipher, so no padding is needed.",
};
const STEPS_KEY = "securechat.stepsOpen";

// Everything the page shows; filled from the server's snapshot and then updated by events.
const state = {
  identity: "",
  directoryUrl: null,
  cert: { status: "NONE" },
  peers: {},
  sessions: {},
  history: {},
  steps: [],
  unread: {},
  selected: null,
  choice: { kex: "DH", mode: "CBC" },
  filter: "ALL",
  stepsOpen: true,
  unseenSteps: 0,
};

const $ = (id) => document.getElementById(id);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

const clock = (iso, withSeconds) =>
  new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: withSeconds ? "2-digit" : undefined, hour12: false });

const sessionLabel = (s) => `${KEX_NAMES[s.kex] || s.kex} · AES-${s.mode}`;

function toast(title, message, error = false) {
  const node = el("div", error ? "toast err" : "toast");
  node.append(el("strong", "", title), el("span", "", message));
  $("toasts").append(node);
  setTimeout(() => node.remove(), 6000);
}

// Polling: the first request asks for the full state; later ones ask only for events newer than lastId.
const POLL_MS = 1000;
let lastId = 0;
let needFull = true;

// One poll, then schedule the next one.
async function poll() {
  try {
    const res = await fetch(needFull ? "/ui/state?full=1" : `/ui/state?since=${lastId}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const s = await res.json();
    setConnection(true);
    if (needFull) {
      applySnapshot(s);
      needFull = false;
    // Event ids went backwards: the instance restarted, so reload everything next time.
    } else if (s.last_id < lastId) {
      needFull = true;
      return;
    } else {
      for (const ev of s.events) {
        if (ev.kind === "step") onStep(ev.data);
        else if (ev.kind === "message") onMessage(ev.data);
        else if (ev.kind === "error") toast(ev.data.title, ev.data.message, true);
      }
      applyLive(s);
    }
    lastId = s.last_id;
  } catch {
    setConnection(false);
  } finally {
    setTimeout(poll, POLL_MS);
  }
}

// Redraw the certificate, peers and sessions only when they changed.
function applyLive(s) {
  if (JSON.stringify(s.cert) !== JSON.stringify(state.cert)) {
    state.cert = s.cert;
    renderCert();
  }
  const sel = state.selected;
  const selectedBefore = JSON.stringify(state.sessions[sel] || null);
  if (JSON.stringify(s.peers) !== JSON.stringify(state.peers) ||
      JSON.stringify(s.sessions) !== JSON.stringify(state.sessions)) {
    state.peers = s.peers;
    state.sessions = s.sessions;
    if (sel && !(sel in state.peers)) state.selected = null;
    if (JSON.stringify(state.sessions[sel] || null) !== selectedBefore) syncChoice();
    renderPeers();
    renderSelection();
  }
}

function setConnection(up) {
  $("conn").className = up ? "conn on" : "conn off";
  $("conn").lastElementChild.textContent = up ? "Connected" : "Instance unreachable";
}

// Full state: on first load or after a restart.
function applySnapshot(s) {
  Object.assign(state, {
    identity: s.identity,
    directoryUrl: s.directory_url,
    cert: s.cert,
    peers: s.peers,
    sessions: s.sessions || {},
    history: s.history,
    steps: s.steps,
  });
  if (state.selected === null) state.selected = new URLSearchParams(location.search).get("peer");
  if (state.selected && !(state.selected in state.peers)) state.selected = null;
  syncChoice();
  $("identity").textContent = `${s.identity} :${s.port}`;
  document.title = `${s.identity} · SecureChat`;
  if (s.directory_url) {
    $("panel-link").href = s.directory_url;
    $("panel-link").hidden = false;
  }
  renderCert();
  renderPeers();
  renderSelection();
  renderChat();
  renderSteps();
}

// A new chat message: show it, or count it as unread if another peer is open.
function onMessage(msg) {
  (state.history[msg.peer] ||= []).push(msg);
  if (msg.peer === state.selected) {
    appendBubble(msg);
  } else if (msg.incoming) {
    state.unread[msg.peer] = (state.unread[msg.peer] || 0) + 1;
    renderPeers();
  }
}

function renderCert() {
  const c = state.cert;
  $("cert-subject").textContent = c.subject ? `CN=${c.subject}` : "—";
  $("cert-issuer").textContent = c.issuer ? `CN=${c.issuer}` : "—";
  $("cert-serial").textContent = c.serial || "—";
  updateExpiry();
}

function setCertStatus(status) {
  const [text, cls] = CERT_STATES[status] || [status, ""];
  $("cert-status").textContent = text;
  $("cert-dot").className = `dot ${cls}`;
  $("cert-status").parentElement.classList.toggle("bad", cls === "bad");
}

// Certificate countdown, updated every second.
function updateExpiry() {
  const c = state.cert;
  const out = $("cert-expires");
  if (!c.not_after) {
    out.textContent = "—";
    out.classList.remove("warn");
    setCertStatus(c.status);
    return;
  }
  const left = Math.floor((new Date(c.not_after) - Date.now()) / 1000);
  if (left <= 0) {
    out.textContent = "expired";
    out.classList.add("warn");
    setCertStatus("EXPIRED");
    return;
  }
  const h = Math.floor(left / 3600), m = Math.floor((left % 3600) / 60), sec = left % 60;
  out.textContent = h ? `in ${h}h ${String(m).padStart(2, "0")}m` : `in ${m}:${String(sec).padStart(2, "0")}`;
  out.classList.toggle("warn", left < 60);
  setCertStatus(c.status);
}

// Renew button: the instance asks the CA for a new certificate.
async function renewCert() {
  $("renew-btn").disabled = true;
  if (await post("/ui/renew")) toast("Certificate renewed", "A new certificate was issued by the CA.");
  $("renew-btn").disabled = false;
}

// Peer list on the left; a green dot means there is a session.
function renderPeers() {
  const list = $("peers");
  list.replaceChildren();
  const names = Object.keys(state.peers).sort();
  $("peer-count").textContent = names.length ? String(names.length) : "";
  if (!names.length) {
    const hint = el("li", "empty", "No other users yet. ");
    if (state.directoryUrl) {
      const a = el("a", "", "Add one in the control panel");
      a.href = state.directoryUrl;
      a.target = "_blank";
      a.rel = "noopener";
      hint.append(a);
    }
    list.append(hint);
    return;
  }
  for (const peer of names) {
    const session = state.sessions[peer];
    const li = el("li");
    li.tabIndex = 0;
    li.classList.toggle("secure", Boolean(session));
    li.classList.toggle("selected", peer === state.selected);
    li.append(el("span", "dot"), el("span", "peer-name", peer));
    if (state.unread[peer]) li.append(el("span", "badge", String(state.unread[peer])));
    else if (session) li.append(el("span", "peer-session", `${session.kex} · ${session.mode}`));
    li.title = session ? `Secure session: ${sessionLabel(session)}` : "No session yet";
    li.onclick = () => selectPeer(peer);
    li.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); selectPeer(peer); } };
    list.append(li);
  }
}

// When a session exists, show its kex and mode in the toggles.
function syncChoice() {
  const session = state.selected && state.sessions[state.selected];
  if (session) state.choice = { kex: session.kex, mode: session.mode };
}

function selectPeer(peer) {
  state.selected = peer;
  delete state.unread[peer];
  syncChoice();
  const session = state.sessions[peer];
  renderPeers();
  renderSelection();
  renderChat();
  if (session) $("msg-input").focus();
}

function renderChoices() {
  for (const group of document.querySelectorAll(".segmented[data-group]")) {
    const key = group.dataset.group;
    for (const b of group.querySelectorAll("button")) {
      b.setAttribute("aria-pressed", String(b.dataset.value === state.choice[key]));
    }
  }
  $("kex-hint").textContent = HINTS[state.choice.kex];
  $("mode-hint").textContent = HINTS[state.choice.mode];
}

// Handshake panel and message box for the selected peer.
function renderSelection() {
  const peer = state.selected;
  const session = peer && state.sessions[peer];
  $("handshake-panel").hidden = !peer;
  $("msg-input").disabled = !session;
  $("send-btn").disabled = !session;
  $("msg-input").placeholder = session ? `Message ${peer}, encrypted with AES-${session.mode}` : "Run the handshake to start messaging";

  if (!peer) {
    $("chat-title").textContent = "No peer selected";
    $("chat-session").textContent = "";
    return;
  }
  $("chat-title").textContent = peer;
  $("chat-session").textContent = session ? `Secure session · ${sessionLabel(session)}` : "No session";
  $("chat-session").className = session ? "chat-session ok" : "chat-session";
  $("handshake-title").textContent = `Handshake with ${peer}`;
  $("handshake-btn").textContent = session ? "Redo handshake" : "Start handshake";
  $("session-note").hidden = !session;
  if (session) $("session-note").textContent = `Current session uses ${sessionLabel(session)}. A new handshake replaces it.`;
  renderChoices();
}

// Ask our instance to run the handshake with the chosen key exchange and cipher mode.
async function startHandshake() {
  const peer = state.selected;
  if (!peer) return;
  const { kex, mode } = state.choice;
  const btn = $("handshake-btn");
  btn.disabled = true;
  btn.textContent = "Handshaking…";
  if (await post("/ui/handshake", { peer, kex, mode })) {
    toast("Secure session", `${peer}: ${KEX_NAMES[kex]}, AES-${mode}`);
  }
  btn.disabled = false;
  renderSelection();
}

function renderChat() {
  const box = $("messages");
  box.replaceChildren();
  if (state.selected === null) {
    box.append(el("p", "empty", "Pick a peer on the left to start a conversation."));
    return;
  }
  const history = state.history[state.selected] || [];
  if (!history.length) {
    const text = state.sessions[state.selected]
      ? `No messages with ${state.selected} yet.`
      : `Choose a key exchange and cipher on the left, then run the handshake with ${state.selected}.`;
    box.append(el("p", "empty", text));
    return;
  }
  history.forEach(appendBubble);
}

function appendBubble(msg) {
  const box = $("messages");
  box.querySelector(".empty")?.remove();
  const wrap = el("div", msg.incoming ? "msg in" : "msg out");
  wrap.append(el("div", "bubble", msg.text), el("span", "meta", `${clock(msg.time)} · AES-${msg.mode}`));
  box.append(wrap);
  box.scrollTop = box.scrollHeight;
}

// POST to our instance. A 502 was already shown as an error event, so no extra pop-up then.
async function post(path, body) {
  let res;
  try {
    res = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    toast("Server unreachable", "Could not reach this instance's server.", true);
    return false;
  }
  if (res.ok) return true;
  if (res.status !== 502) {
    const data = await res.json().catch(() => ({}));
    const detail = Array.isArray(data.detail) ? data.detail.map((d) => d.msg).join("; ") : data.detail;
    toast(`Request failed (${res.status})`, detail || res.statusText, true);
  }
  return false;
}

// Send a message; our instance encrypts it and posts it to the peer.
async function sendMessage(event) {
  event.preventDefault();
  const input = $("msg-input");
  const text = input.value.trim();
  const peer = state.selected;
  if (!text || !peer) return;
  input.value = "";
  $("send-btn").disabled = true;
  if (!(await post("/ui/send", { peer, text }))) input.value = text;
  renderSelection();
  input.focus();
}

// Show or hide the crypto steps panel and remember the choice.
function setStepsOpen(open, remember = true) {
  state.stepsOpen = open;
  $("shell").classList.toggle("no-steps", !open);
  $("steps-toggle").setAttribute("aria-pressed", String(open));
  if (open) {
    state.unseenSteps = 0;
    const list = $("steps");
    list.scrollTop = list.scrollHeight;
  }
  $("unseen").hidden = open || !state.unseenSteps;
  $("unseen").textContent = String(state.unseenSteps);
  if (remember) {
    try { localStorage.setItem(STEPS_KEY, open ? "1" : "0"); } catch {}
  }
}

function renderFilters() {
  const box = $("filters");
  box.replaceChildren();
  for (const cat of ["ALL", ...CATEGORIES]) {
    const b = el("button", "", FILTER_LABELS[cat]);
    b.type = "button";
    b.setAttribute("aria-pressed", String(cat === state.filter));
    b.onclick = () => { state.filter = cat; renderFilters(); renderSteps(); };
    box.append(b);
  }
}

// Crypto steps panel: every key generation, certificate check, handshake step and encryption.
function renderSteps() {
  const list = $("steps");
  list.replaceChildren();
  $("step-count").textContent = state.steps.length ? String(state.steps.length) : "";
  state.steps.forEach((s) => appendStep(s, false));
  if (!list.children.length) {
    list.append(el("li", "empty", state.steps.length
      ? "No steps in this category yet."
      : "Nothing yet. Key generation, certificate checks, handshakes and encryption are listed here as they happen."));
  }
}

function onStep(step) {
  state.steps.push(step);
  appendStep(step, true);
  if (!state.stepsOpen) {
    state.unseenSteps += 1;
    $("unseen").textContent = String(state.unseenSteps);
    $("unseen").hidden = false;
  }
}

// Add one step, keeping the list scrolled to the bottom if it already was.
function appendStep(step, fresh) {
  $("step-count").textContent = String(state.steps.length);
  if (state.filter !== "ALL" && step.category !== state.filter) return;
  const list = $("steps");
  list.querySelector(".empty")?.remove();
  const atBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 40;
  const li = el("li", "step");
  if (fresh) li.classList.add("fresh");
  if (step.category === "ERROR") li.classList.add("error");
  li.append(
    el("time", "", clock(step.time, true)),
    el("span", `cat ${step.category}`, step.category),
    el("strong", "", step.title),
  );
  if (step.detail) li.append(el("span", "detail", step.detail));
  for (const [label, value] of Object.entries(step.values || {})) li.append(stepValue(label, value));
  list.append(li);
  if (atBottom || !fresh) list.scrollTop = list.scrollHeight;
}

// One full key or data value of a step, with a button that copies it.
function stepValue(label, value) {
  const row = el("div", "value");
  const btn = el("button", "copy", "Copy");
  btn.type = "button";
  btn.title = `Copy ${label}`;
  btn.onclick = async () => {
    try {
      await navigator.clipboard.writeText(value);
      btn.textContent = "Copied";
    } catch {
      btn.textContent = "Failed";
    }
    setTimeout(() => { btn.textContent = "Copy"; }, 1200);
  };
  row.append(el("span", "label", label), el("code", "", value), btn);
  return row;
}

// Wire up the buttons.
$("composer").addEventListener("submit", sendMessage);
$("handshake-btn").addEventListener("click", startHandshake);
$("renew-btn").addEventListener("click", renewCert);
$("clear-steps").addEventListener("click", () => { state.steps = []; renderSteps(); });
$("steps-toggle").addEventListener("click", () => setStepsOpen(!state.stepsOpen));
$("steps-close").addEventListener("click", () => setStepsOpen(false));
for (const group of document.querySelectorAll(".segmented[data-group]")) {
  for (const b of group.querySelectorAll("button")) {
    b.addEventListener("click", () => { state.choice[group.dataset.group] = b.dataset.value; renderChoices(); });
  }
}

// Start-up.
let savedOpen = null;
try { savedOpen = localStorage.getItem(STEPS_KEY); } catch {}
setStepsOpen(savedOpen === null ? window.innerWidth > 1180 : savedOpen === "1", false);
renderFilters();
renderChat();
renderSteps();
setInterval(updateExpiry, 1000);
poll();
