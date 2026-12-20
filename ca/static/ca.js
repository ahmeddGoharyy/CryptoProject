// CA admin page: certificate list with details, renew and revoke, the revocation list, and the activity log.
// Polls the CA's admin API (overview every 3 s, activity every 2 s).

const $ = (id) => document.getElementById(id);
const OVERVIEW_MS = 3000;
const ACTIVITY_MS = 2000;

// Page state: the last overview, the table filter and search, and the dialog in progress.
const state = {
  data: null,
  fetchedAt: 0,
  lastJson: "",
  filter: "all",
  search: "",
  lastEvent: 0,
  flash: new Set(),
  revoking: null,
};

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
}

function shortHex(hex, n = 16) {
  return hex.length > n ? `${hex.slice(0, n)}…` : hex;
}

// Show the start of a SHA-256 fingerprint as aa:bb:cc...
function fingerprint(hex) {
  return hex.slice(0, 16).match(/../g).join(":") + "…";
}

function when(iso) {
  const d = new Date(iso);
  return d.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

// Format seconds as d/h, h:mm or m:ss.
function duration(seconds) {
  const s = Math.abs(seconds);
  if (s >= 86400) return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
  if (s >= 3600) return `${Math.floor(s / 3600)}h ${String(Math.floor((s % 3600) / 60)).padStart(2, "0")}m`;
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

// Seconds until expiry, counted down locally between polls.
function secondsLeft(cert) {
  return cert.seconds_left - Math.floor((Date.now() - state.fetchedAt) / 1000);
}

function toast(title, message, error = false) {
  const node = el("div", error ? "toast err" : "toast");
  node.append(el("strong", "", title), el("span", "", message));
  $("toasts").append(node);
  setTimeout(() => node.remove(), 6000);
}

// Call the admin API and turn an error answer into an Error.
async function api(path, options = {}) {
  const res = await fetch(path, { headers: { "content-type": "application/json" }, ...options });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.detail || `HTTP ${res.status}`);
  return body;
}

function setConn(ok) {
  $("conn").className = ok ? "conn on" : "conn off";
  $("conn").lastElementChild.textContent = ok ? "CA online" : "CA offline";
}

// Fetch the overview and redraw only if something besides the countdowns changed.
async function refresh() {
  try {
    const data = await api("/admin/api/overview");
    state.fetchedAt = Date.now();
    setConn(true);
    const json = JSON.stringify({ ...data, now: null, root: { ...data.root, seconds_left: null },
      certificates: data.certificates.map((c) => ({ ...c, seconds_left: null })) });
    state.data = data;
    if (json !== state.lastJson) {
      state.lastJson = json;
      render();
    }
    tick();
  } catch {
    setConn(false);
  }
}

// Summary numbers, root card, certificate table and revocation list.
function render() {
  const d = state.data;
  const valid = d.certificates.filter((c) => c.status === "valid").length;
  $("n-valid").textContent = valid;
  $("n-expired").textContent = d.certificates.length - valid;
  $("n-revoked").textContent = d.revoked.length;
  $("n-waiting").textContent = d.not_enrolled.length;
  $("lifetime").textContent = duration(d.validity_seconds);
  renderRoot(d.root);
  renderCerts();
  renderRevoked(d.revoked);
  const reasons = $("revoke-reason");
  if (!reasons.options.length) for (const r of d.reasons) reasons.append(new Option(r, r));
}

function kvItems(target, pairs) {
  target.replaceChildren();
  for (const [k, v, cls] of pairs) {
    const wrap = el("div");
    const dd = el("dd", cls || "", v);
    wrap.append(el("dt", "", k), dd);
    target.append(wrap);
  }
}

// The root certificate card. Its self-signature is checked by the server.
function renderRoot(root) {
  kvItems($("root-kv"), [
    ["Subject", `CN=${root.subject}`],
    ["Serial", root.serial],
    ["Valid until", when(root.not_after)],
    ["Key", `RSA-${root.key_bits}, e = ${root.exponent}`],
    ["Modulus n", `0x${shortHex(root.modulus, 24)}`],
    ["SHA-256 fingerprint", fingerprint(root.fingerprint)],
    ["Self-signature", root.signature_ok ? "verifies ✓" : "INVALID", root.signature_ok ? "" : "bad-sig"],
    ["Algorithm", root.signature_algorithm],
  ]);
}

// Certificates that match the status filter and the search box.
function visibleCerts() {
  const q = state.search.trim().toLowerCase();
  return state.data.certificates.filter((c) =>
    (state.filter === "all" || c.status === state.filter) && (!q || c.identity.toLowerCase().includes(q)));
}

// The certificate table with Details, Renew, download and Revoke buttons.
function renderCerts() {
  const rows = $("cert-rows");
  rows.replaceChildren();
  const certs = visibleCerts();
  for (const c of certs) {
    const tr = el("tr");
    tr.dataset.identity = c.identity;
    if (state.flash.has(c.identity)) tr.className = "flash";

    const status = el("span", "status");
    status.append(el("i", `dot ${c.status}`), el("span", "", c.status === "valid" ? "Valid" : "Expired"));
    const left = el("span", "left");
    left.dataset.left = c.identity;
    const sig = c.signature_ok ? "" : " ⚠ bad CA signature";

    const actions = el("div", "row-actions");
    const details = el("button", "btn sm", "Details");
    details.onclick = () => showDetails(c);
    const renew = el("button", "btn sm", "Renew");
    renew.title = "Issue a new certificate for the same key, valid from now";
    renew.onclick = () => renewCert(c.identity, renew);
    const download = el("a", "btn sm", "⬇");
    download.href = `/admin/api/certificates/${encodeURIComponent(c.identity)}.crt`;
    download.title = "Download PEM";
    download.setAttribute("aria-label", `Download ${c.identity}'s certificate`);
    const revoke = el("button", "btn sm danger-outline", "Revoke");
    revoke.onclick = () => askRevoke(c.identity);
    actions.append(details, renew, download, revoke);

    const cells = [
      el("td", "name", c.identity),
      el("td"), el("td"),
      el("td", "mono", shortHex(c.serial_hex, 12)),
      el("td", "mono", `RSA-${c.key_bits} · ${shortHex(c.modulus, 10)}`),
      el("td", "mono", fingerprint(c.fingerprint) + sig),
      el("td"),
    ];
    cells[1].append(status);
    cells[2].append(left);
    cells[6].append(actions);
    if (!c.signature_ok) cells[5].classList.add("bad-sig");
    tr.append(...cells);
    rows.append(tr);
  }
  state.flash.clear();

  const empty = $("certs-empty");
  empty.hidden = certs.length > 0;
  empty.textContent = state.data.certificates.length
    ? "No certificate matches the filter."
    : "No certificates issued yet. They appear here when instances enroll.";
  const waiting = state.data.not_enrolled;
  $("waiting-note").hidden = !waiting.length;
  $("waiting-note").textContent = waiting.length
    ? `Authorized but not enrolled yet: ${waiting.join(", ")}.` : "";
}

// Update the "expires in" column every second.
function tick() {
  if (!state.data) return;
  for (const c of state.data.certificates) {
    const node = document.querySelector(`[data-left="${CSS.escape(c.identity)}"]`);
    if (!node) continue;
    const left = secondsLeft(c);
    node.textContent = left > 0 ? `in ${duration(left)}` : `${duration(left)} ago`;
    node.className = left <= 0 ? "left bad" : left < 60 ? "left warn" : "left";
    node.title = when(c.not_after);
  }
}

// The revocation list (newest first).
function renderRevoked(list) {
  const rows = $("revoked-rows");
  rows.replaceChildren();
  for (const r of list) {
    const tr = el("tr");
    tr.append(el("td", "name", r.identity), el("td", "mono", r.serial), el("td", "", r.reason),
              el("td", "", when(r.revoked_at)), el("td", "", when(r.not_after)));
    rows.append(tr);
  }
  $("revoked-empty").hidden = list.length > 0;
  $("revoked-count").textContent = list.length ? `${list.length} entr${list.length === 1 ? "y" : "ies"}` : "";
}

// Details dialog with every field of a certificate and its PEM text.
function showDetails(c) {
  $("details-title").textContent = c.identity ? `Certificate of ${c.identity}` : "Root certificate";
  kvItems($("details-kv"), [
    ["Subject", `CN=${c.subject}`],
    ["Issuer", `CN=${c.issuer}`],
    ["Serial", `${c.serial} (0x${c.serial_hex})`],
    ["Not before", `${when(c.not_before)} (${c.not_before})`],
    ["Not after", `${when(c.not_after)} (${c.not_after})`],
    ["Public key", `RSA-${c.key_bits}, e = ${c.exponent}`],
    ["Modulus n", `0x${c.modulus}`],
    ["Signature", `${c.signature_algorithm}, made with our own RSA + SHA-256`],
    ["CA signature check", c.signature_ok ? "verifies with the CA's public key ✓" : "DOES NOT VERIFY", c.signature_ok ? "" : "bad-sig"],
    ["SHA-256 fingerprint", c.fingerprint.match(/../g).join(":")],
  ]);
  $("details-pem").textContent = c.pem;
  $("details").showModal();
}

// Admin renew: the CA signs a new certificate for the same key.
async function renewCert(identity, button) {
  button.disabled = true;
  try {
    const cert = await api(`/admin/api/certificates/${encodeURIComponent(identity)}/renew`, { method: "POST" });
    state.flash.add(identity);
    toast("Certificate renewed", `${identity}: new serial ${shortHex(cert.serial_hex, 12)}, valid until ${when(cert.not_after)}. The instance picks it up on its next check.`);
    await refresh();
  } catch (e) {
    toast("Renewal failed", e.message, true);
  } finally {
    button.disabled = false;
  }
}

// Open the revoke dialog to pick a reason.
function askRevoke(identity) {
  state.revoking = identity;
  $("revoke-name").textContent = identity;
  for (const n of document.querySelectorAll(".rv-name")) n.textContent = identity;
  $("revoke-reason").value = "keyCompromise";
  $("revoke").showModal();
}

// When the dialog closes with "confirm", revoke the certificate.
$("revoke").addEventListener("close", async () => {
  const identity = state.revoking;
  state.revoking = null;
  if ($("revoke").returnValue !== "confirm" || !identity) return;
  try {
    const entry = await api(`/admin/api/certificates/${encodeURIComponent(identity)}/revoke`, {
      method: "POST", body: JSON.stringify({ reason: $("revoke-reason").value }) });
    toast("Certificate revoked", `${identity} (serial ${shortHex(entry.serial, 12)}), reason: ${entry.reason}.`);
    await refresh();
  } catch (e) {
    toast("Revocation failed", e.message, true);
  }
});

$("copy-pem").onclick = async () => {
  try {
    await navigator.clipboard.writeText($("details-pem").textContent);
    toast("Copied", "PEM copied to the clipboard.");
  } catch {
    toast("Copy failed", "Select the text and copy it by hand.", true);
  }
};

$("root-details").onclick = () => state.data && showDetails({ ...state.data.root, identity: null });

$("search").addEventListener("input", (e) => { state.search = e.target.value; if (state.data) { renderCerts(); tick(); } });
$("filters").addEventListener("click", (e) => {
  const chip = e.target.closest(".chip");
  if (!chip) return;
  state.filter = chip.dataset.filter;
  for (const c of document.querySelectorAll(".chip")) c.classList.toggle("on", c === chip);
  if (state.data) { renderCerts(); tick(); }
});

// Fetch new activity log entries (only those after the last one we have).
async function pollActivity() {
  try {
    const { events } = await api(`/admin/api/activity?after=${state.lastEvent}`);
    const list = $("events");
    for (const ev of events) {
      state.lastEvent = Math.max(state.lastEvent, ev.id);
      const li = el("li", `event ${ev.level}`);
      const t = el("time", "", when(ev.time));
      t.dateTime = ev.time;
      li.append(t, el("span", "msg", ev.message));
      list.prepend(li);
    }
    while (list.children.length > 200) list.lastElementChild.remove();
    $("events-empty").hidden = list.children.length > 0;
  } catch {
  }
}

refresh();
pollActivity();
setInterval(refresh, OVERVIEW_MS);
setInterval(pollActivity, ACTIVITY_MS);
setInterval(tick, 1000);
