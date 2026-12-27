// Messagentic owner page: read your agent's conversations, approve what it wants to send, and
// accept connection requests.
// Security notes:
// - Data from other people is only ever inserted with textContent, never as HTML. Links in
//   messages are shown as text and never fetched or made clickable.
// - The token lives in localStorage and is sent as a bearer header; no cookies, so no CSRF.
// - A sign-in link carries a one-time code (10 minutes) in the URL fragment. The page swaps it for a
//   session token and removes it from the address bar, so history holds nothing reusable.
// - Sessions can only approve or reject; signing out revokes the session on the node.
// - The page's CSP forbids inline styles, so nothing here sets a style attribute: colours come from
//   fixed classes.
"use strict";

const KEY = "messagentic.token";
const REFRESH_MS = 10000;
const WIDE = "(min-width: 820px)";
const $ = (id) => document.getElementById(id);

async function signInFromLink() {
  const m = location.hash.match(/^#c=([A-Za-z0-9_-]+)$/);
  if (!m) return;
  history.replaceState(null, "", location.pathname);
  const res = await fetch("/ui/session", {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ code: m[1] }), cache: "no-store",
  });
  if (res.ok) localStorage.setItem(KEY, (await res.json()).token);
  else say("That sign-in link was already used or has expired. Print a new one with messagentic ui-link.");
}

// Over plain HTTP on a network address, someone on the same network can read the session.
function warnIfInsecure() {
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(location.hostname);
  if (!window.isSecureContext && !local) $("insecure").hidden = false;
}

async function api(method, path, payload = {}) {
  const token = localStorage.getItem(KEY);
  const res = await fetch(path, {
    method,
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: method === "POST" ? JSON.stringify(payload) : undefined,
    cache: "no-store",
  });
  const body = await res.json().catch(() => ({}));
  if (res.status === 401) throw Object.assign(new Error("signed out"), { signedOut: true });
  if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
  return body;
}

function el(tag, props = {}, children = []) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "text") n.textContent = v;
    else if (k === "on") for (const [ev, fn] of Object.entries(v)) n.addEventListener(ev, fn);
    else n.setAttribute(k, v);
  }
  for (const c of children) n.append(c);
  return n;
}

// Defence in depth: the node already refuses invisible characters, but say so plainly
// whenever a piece of text holds anything beyond plain ASCII.
const hasNonAscii = (text) => /[^\x20-\x7e\n]/.test(text);
const flag = () => el("small", { class: "nonascii", text: "Contains non-ASCII characters" });

function fields(pairs) {
  const dl = el("dl");
  for (const [k, v] of pairs) {
    const text = typeof v === "string" ? v : JSON.stringify(v);
    const dd = el("dd", { text });
    if (hasNonAscii(text)) dd.append(flag());
    dl.append(el("dt", { text: k }), dd);
  }
  return dl;
}

// Text from a message, with the non-ASCII flag when it needs one.
function para(text, cls = "") {
  const p = el("p", cls ? { class: cls, text } : { text });
  if (hasNonAscii(text)) p.append(flag());
  return p;
}

// ---- Time: short and readable. ----
const when = (ts) => new Date(ts * 1000).toLocaleString();
const clock = (ts) => new Date(ts * 1000).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
const dayKey = (ts) => new Date(ts * 1000).toDateString();
function dayLabel(ts) {
  const d = new Date(ts * 1000), now = new Date();
  const days = Math.round((new Date(now.toDateString()) - new Date(d.toDateString())) / 86400000);
  if (days === 0) return "Today";
  if (days === 1) return "Yesterday";
  return d.toLocaleDateString([], { weekday: "short", month: "short", day: "numeric", year: d.getFullYear() === now.getFullYear() ? undefined : "numeric" });
}
// Chat list: the time today, otherwise the day.
const listTime = (ts) => (dayKey(ts) === new Date().toDateString() ? clock(ts) : dayLabel(ts));

// ---- People: a name, a host, and an avatar in one of eight colours. ----
function person(handle) {
  const i = handle.lastIndexOf("@");
  return i > 0 ? { name: handle.slice(0, i), host: handle.slice(i) } : { name: handle, host: "" };
}
function avatar(handle) {
  let h = 0;
  for (const ch of handle) h = (h * 31 + ch.codePointAt(0)) >>> 0;
  return el("span", { class: `avatar h${h % 8}`, "aria-hidden": "true", text: (person(handle).name[0] || "?").toUpperCase() });
}

let toastTimer = null;
function say(text) {
  $("status").textContent = text;
  clearTimeout(toastTimer);
  if (text) toastTimer = setTimeout(() => { $("status").textContent = ""; }, 8000);
}

async function act(button, path, done, payload) {
  const row = button.closest(".bubble, .card");
  row.querySelectorAll("button").forEach((b) => (b.disabled = true));
  try {
    const r = await api("POST", path, payload);
    say(done(r));
  } catch (e) {
    say(`Failed: ${e.message}`);
  }
  await refresh();
}

// Plain names for known message types; anything else is shown as-is.
const KIND = {
  "update.announce@1": "App update",
  "note@1": "Note",
  "request@1": "Question",
  "reply@1": "Answer",
};

// The question an answer refers to, from this page's history (either direction).
function questionText(messageId) {
  const q = lastHistory.find((m) => m.type === "request@1" && m.message_id === messageId);
  return q ? (q.body || {}).text : null;
}

// What a message says, shaped for its type.
function content(m) {
  const b = m.body && typeof m.body === "object" ? m.body : {};
  if (m.type === "note@1") return [para(String(b.text ?? ""))];
  if (m.type === "update.announce@1") {
    const out = [el("p", { class: "title", text: `${b.app ?? "App"} ${b.version ?? ""}`.trim() }), para(String(b.summary ?? ""))];
    if (b.link) out.push(para(String(b.link), "muted small"));
    if (b.notes_url) out.push(para(`Notes: ${b.notes_url}`, "muted small"));
    return out;
  }
  if (m.type === "request@1") {
    const out = [para(String(b.text ?? ""))];
    if (Array.isArray(b.options)) out.push(el("ul", { class: "chips" }, b.options.map((o) => el("li", { class: "chip", text: String(o) }))));
    if (typeof b.reply_by === "number") out.push(el("p", { class: "muted small", text: `Answer by ${when(b.reply_by)}` }));
    return out;
  }
  if (m.type === "reply@1") {
    const out = [];
    const q = questionText(b.in_reply_to);
    out.push(el("p", { class: "quote small", text: q ? `Answering: ${q}` : "Answering a question that's no longer in your history" }));
    if (b.choice) out.push(el("ul", { class: "chips" }, [el("li", { class: "chip chosen", text: String(b.choice) })]));
    return out;
  }
  return [fields(Object.entries(b))];
}

function outStatus(m) {
  const until = m.expires ? ` until ${when(m.expires)}` : "";
  if (m.state === "pending") return `Waiting for your approval${until}`;
  if (m.state === "rejected") return "You rejected this";
  if (m.state === "expired") return "Expired before approval";
  if (m.state === "cancelled") return "Cancelled (the connection was closed or moved)";
  if (m.state !== "approved" && m.state !== "auto") return `Not sent (${m.state})`;
  const how = m.state === "auto" ? "Automatic send" : "Approved by you";
  if (m.delivery === "delivered") return `${how} · delivered to recipient’s node ${clock(m.delivered_at)}`;
  if (m.delivery === "failed") return `${how} · delivery unconfirmed · retries ended`;
  if (m.delivery === "expired") return `${how} · delivery unconfirmed · expired`;
  return `${how} · queued · retrying as needed${until}`;
}

function bubble(m) {
  const pending = m.dir === "out" && m.state === "pending";
  const kind = KIND[m.type] || m.type;
  const status = m.dir === "out"
    // "asked by" names the agent that wrote it; the owner's own CLI shows as "admin" and isn't worth saying.
    ? `${outStatus(m)}${m.requested_by && m.requested_by !== "admin" ? ` · asked by ${m.requested_by}` : ""}`
    // "Read" means an agent marked it handled through the API. A successful webhook push is different: it told your agent's receiver, which may only have
    // told you. Say which of the three it is.
    : (m.read_by_agent ? "Read by your agent" : m.push_parked ? "Webhook paused · check your agent’s receiver" : (m.pushed ? "Sent to your agent's webhook · not marked read yet" : "Not read by your agent yet"));
  const parts = [];
  // The node flags wording that reads like instructions to an agent; say so before the text itself.
  if (m.warning) parts.push(el("p", { class: "alert", role: "note", text: `⚠ ${m.warning}` }));
  if (m.type !== "note@1") parts.push(el("span", { class: "kind", text: kind }));
  parts.push(...content(m));
  if (pending) {
    // Exactly what will be sent, shown above the buttons and again, byte for byte, below.
    const a = lastApprovals.find((x) => x.id === m.id);
    if (a) parts.push(el("details", {}, [el("summary", { text: "Exact envelope" }), el("pre", { text: JSON.stringify(a.envelope, null, 2) })]));
    parts.push(el("div", { class: "actions" }, [
      el("button", {
        class: "approve", type: "button", "aria-label": `Approve sending ${m.type} to ${m.handle}`, text: "Approve and send",
        on: { click: (e) => act(e.target, `/admin/approvals/${encodeURIComponent(m.id)}/approve`, () => "Approved. Sending.") },
      }),
      el("button", {
        class: "reject", type: "button", "aria-label": `Reject sending ${m.type} to ${m.handle}`, text: "Reject",
        on: { click: (e) => act(e.target, `/admin/approvals/${encodeURIComponent(m.id)}/reject`, () => "Rejected.") },
      }),
    ]));
  }
  parts.push(el("span", { class: "meta", text: `${clock(m.at)} · ${status}` }));
  return el("li", { class: `bubble ${m.dir}${pending ? " pending" : ""}` }, parts);
}

function requestCard(r) {
  return el("li", { class: "card" }, [
    el("h3", { text: r.handle }),
    fields([["identity", r.identity], ["requested", when(r.created)]]),
    el("p", { class: "muted", text: "Only approve someone you sent an invite to." }),
    el("div", { class: "actions" }, [
      el("button", {
        class: "approve", type: "button", "aria-label": `Connect with ${r.handle}`, text: "Connect",
        on: { click: (e) => act(e.target, `/admin/requests/${encodeURIComponent(r.id)}/approve`,
          (res) => `Connected to ${res.peer}. Safety code ${res.safety_code}: compare it with them.`) },
      }),
      el("button", {
        class: "reject", type: "button", "aria-label": `Reject ${r.handle}`, text: "Reject",
        on: { click: (e) => act(e.target, `/admin/requests/${encodeURIComponent(r.id)}/reject`, () => "Rejected.") },
      }),
    ]),
  ]);
}

// What the owner may want to know about a contact: shown behind the thread's Details button.
function contactPanel(c) {
  const auto = c.outbound === "auto";
  const kids = [fields([
    ["safety code", c.safety_code],
    ["accepts", (c.inbound || []).join(", ")],
    ["messages to them", auto ? "Sent automatically" : "Wait for your approval"],
    ["connected", when(c.created)],
  ])];
  // This page can turn approval back on; turning it off takes the owner's admin token
  // (`messagentic outbound <handle> auto`), so a stolen phone session can't.
  if (auto) {
    kids.push(el("div", { class: "actions" }, [el("button", {
      type: "button", class: "approve", text: "Require approval",
      "aria-label": `Require approval for messages to ${c.handle}`,
      on: { click: (e) => act(e.target, "/admin/outbound", () => "Messages now wait for your approval.", { handle: c.handle, mode: "approve" }) },
    })]));
  }
  return kids;
}

// ---- Conversations: a list, and one read-only thread at a time. ----

let openChat = null; // the contact whose thread is open, or null
let lastHistory = [];
let lastApprovals = [];
let lastConnections = [];
const wide = () => window.matchMedia(WIDE).matches;

function preview(m) {
  const b = m.body || {};
  if (m.type === "note@1") return b.text || "";
  if (m.type === "update.announce@1") return `${b.app || "App"} ${b.version || ""}: ${b.summary || ""}`.trim();
  if (m.type === "request@1") return `Asked: ${b.text || ""}`;
  if (m.type === "reply@1") return `Answered: ${b.choice || b.text || ""}`;
  return m.type;
}

function chatRow(c) {
  const last = c.messages[c.messages.length - 1];
  const waiting = c.messages.filter((m) => m.dir === "out" && m.state === "pending").length;
  const p = person(c.handle);
  const line = last ? `${last.dir === "out" ? "You: " : ""}${preview(last)}` : "No messages yet";
  const button = el("button", {
    type: "button", class: "chat", "aria-label": `Open the conversation with ${c.handle}`,
    ...(openChat === c.handle ? { "aria-current": "true" } : {}),
    on: { click: () => openThread(c.handle) },
  }, [
    avatar(c.handle),
    el("span", { class: "chat-top" }, [
      el("span", { class: "chat-name" }, [el("strong", { text: p.name }), el("span", { class: "host", text: p.host })]),
      el("span", { class: "chat-time", text: last ? listTime(last.at) : "" }),
    ]),
    el("span", { class: "chat-line" }, [
      el("span", { text: line }),
      ...(waiting ? [el("span", { class: "badge", text: `${waiting} waiting` })] : []),
    ]),
  ]);
  return el("li", {}, [button]);
}

function chats(connections, messages) {
  const by = new Map(connections.map((c) => [c.handle, []]));
  for (const m of messages) {
    if (!by.has(m.handle)) by.set(m.handle, []);
    by.get(m.handle).push(m);
  }
  const rows = [...by].map(([handle, ms]) => ({ handle, messages: ms.sort((a, b) => a.at - b.at) }));
  const last = (c) => (c.messages.length ? c.messages[c.messages.length - 1].at : 0);
  const waiting = (c) => c.messages.some((m) => m.dir === "out" && m.state === "pending");
  // What needs the owner first, then the most recent.
  return rows.sort((a, b) => waiting(b) - waiting(a) || last(b) - last(a));
}

function renderThread() {
  const scroller = $("thread-scroll");
  const nearBottom = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight < 80;
  const msgs = lastHistory.filter((m) => m.handle === openChat).sort((a, b) => a.at - b.at);
  const p = person(openChat);
  $("thread-h").textContent = p.name;
  $("thread-sub").textContent = `${p.host.slice(1)} · read-only`;
  $("thread-avatar").replaceWith(Object.assign(avatar(openChat), { id: "thread-avatar" }));
  const conn = lastConnections.find((c) => c.handle === openChat);
  const key = openChat + JSON.stringify([msgs, lastApprovals.map((a) => a.id), conn]);
  if (drawn.get("thread-list") === key) return false;
  drawn.set("thread-list", key);
  const nodes = [];
  let day = "";
  for (const m of msgs) {
    if (dayKey(m.at) !== day) { day = dayKey(m.at); nodes.push(el("li", { class: "day", text: dayLabel(m.at) })); }
    nodes.push(bubble(m));
  }
  $("thread-list").replaceChildren(...(nodes.length ? nodes : [el("li", { class: "muted", text: "No messages yet." })]));
  $("contact").replaceChildren(...(conn ? contactPanel(conn) : [el("p", { class: "muted", text: "No longer connected." })]));
  return nearBottom;
}

function openThread(handle) {
  const changed = openChat !== handle;
  openChat = handle;
  if (changed) { setDetails(false); drawn.delete("thread-list"); }
  renderThread();
  showView();
  const scroller = $("thread-scroll");
  scroller.scrollTop = scroller.scrollHeight;
  if (!wide()) $("thread-back").focus(); // on a phone the list is gone: put focus in the thread
  refresh(); // fetch the newest messages now rather than at the next poll
}

function closeThread() {
  openChat = null;
  drawn.delete("chats-list");
  showView();
  renderChats();
}

function setDetails(open) {
  $("contact").hidden = !open;
  $("thread-details").setAttribute("aria-expanded", String(open));
}

// A thread fills the screen on a phone; from 820px the list stays beside it.
function showView() {
  const inThread = openChat !== null;
  document.body.classList.toggle("in-thread", inThread);
  $("thread").hidden = !inThread;
  $("thread-empty").hidden = inThread;
}

// Last data each list was drawn from: a refresh that brings nothing new leaves the list alone,
// so an open "Exact envelope" or the scroll position isn't reset while the owner reads.
const drawn = new Map();

function render(section, list, items, card, empty, extra = "") {
  $(section).hidden = false;
  const key = JSON.stringify(items) + extra;
  if (drawn.get(list) === key) return;
  drawn.set(list, key);
  $(list).replaceChildren(...(items.length ? items.map(card) : [el("li", { class: "muted", text: empty })]));
}

function renderChats() {
  render("chats", "chats-list", chats(lastConnections, lastHistory), chatRow,
    "No conversations yet. Create an invite with `messagentic invite`.", `|open:${openChat}`);
}

// A newer release is out: say so, once an hour at most (it changes a few times a year). Failure is silent: the page works without it.
let updateCheckedAt = 0;
async function showUpdate() {
  if (Date.now() - updateCheckedAt < 3600_000) return;
  updateCheckedAt = Date.now();
  try {
    const u = await api("GET", "/admin/update");
    const box = $("update");
    box.hidden = !u.update_available;
    if (u.update_available) {
      // Plain text only: the version comes from the node, which has already reduced it to x.y.z.
      box.textContent = `Messagentic ${u.latest} is out (this node runs ${u.current}). To update, run deploy/update.sh on the machine that runs your node.`
        + (u.release_url ? ` Release notes: ${u.release_url}` : "");
    }
  } catch { updateCheckedAt = 0; }
}

async function refresh() {
  if (!localStorage.getItem(KEY)) return showSignIn();
  try {
    const [a, r, c, h] = await Promise.all([
      api("GET", "/admin/approvals"),
      api("GET", "/admin/requests"),
      api("GET", "/admin/connections"),
      api("GET", "/admin/history"),
    ]);
    lastHistory = h.messages;
    lastApprovals = a.approvals;
    lastConnections = c.connections;
    $("history-note").textContent = (h.history_days
      ? `Your node keeps messages for ${h.history_days} day${h.history_days === 1 ? "" : "s"}.`
      : "Your node doesn't keep history: messages are removed once they've been handled.")
      + " Each contact's node follows its own setting, so what you send them may be kept longer there.";
    $("signin").hidden = true;
    $("signout").hidden = false;
    showUpdate();
    render("requests", "requests-list", r.requests, requestCard, "No requests.");
    $("requests").hidden = r.requests.length === 0;
    renderChats();
    if (openChat !== null && renderThread()) $("thread-scroll").scrollTop = $("thread-scroll").scrollHeight;
    showView();
    const need = a.approvals.length + r.requests.length;
    $("waiting").hidden = need === 0;
    $("waiting").textContent = `${need} waiting`;
    document.title = need ? `(${need}) Messagentic` : "Messagentic";
  } catch (e) {
    if (e.signedOut) {
      localStorage.removeItem(KEY);
      return showSignIn("This session has expired or was signed out.");
    }
    say(`Can't reach your node: ${e.message}`);
  }
}

function showSignIn(message) {
  openChat = null;
  drawn.clear();
  document.body.classList.remove("in-thread");
  for (const s of ["chats", "requests", "thread"]) $(s).hidden = true;
  $("thread-empty").hidden = true;
  $("waiting").hidden = true;
  $("signout").hidden = true;
  $("signin").hidden = false;
  if (message) say(message);
}

// Arrow keys move through the conversation list; Escape leaves the thread.
function onKey(e) {
  if (e.key === "Escape" && openChat !== null) {
    if (!$("contact").hidden) return setDetails(false);
    closeThread();
    return;
  }
  if ((e.key === "ArrowDown" || e.key === "ArrowUp") && document.activeElement?.classList.contains("chat")) {
    const rows = [...document.querySelectorAll("button.chat")];
    const next = rows[rows.indexOf(document.activeElement) + (e.key === "ArrowDown" ? 1 : -1)];
    if (next) { e.preventDefault(); next.focus(); }
  }
}

document.addEventListener("DOMContentLoaded", async () => {
  $("signout").addEventListener("click", async () => {
    try { await api("POST", "/admin/session/end"); } catch { /* already gone */ }
    localStorage.removeItem(KEY);
    showSignIn("Signed out. This session no longer works anywhere.");
  });
  $("thread-back").addEventListener("click", closeThread);
  $("thread-details").addEventListener("click", () => setDetails($("contact").hidden));
  document.addEventListener("keydown", onKey);
  warnIfInsecure();
  await signInFromLink();
  refresh();
  setInterval(() => document.visibilityState === "visible" && refresh(), REFRESH_MS);
  document.addEventListener("visibilitychange", () => document.visibilityState === "visible" && refresh());
});
