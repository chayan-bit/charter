// Room page for `chart-room ui`. Room text is untrusted: it only ever goes in through textContent.
"use strict";
const token = new URLSearchParams(location.search).get("token") || "";
const $ = (id) => document.getElementById(id);
let next = 0;
let me = "";

async function api(path, init = {}) {
  const r = await fetch(path, { ...init, headers: { "x-room-token": token, ...(init.headers || {}) } });
  const body = await r.text();
  if (!r.ok) throw new Error(body || String(r.status));
  return JSON.parse(body);
}

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function row(e) {
  const li = el("li", "entry kind-" + e.kind.replace(/[^a-z]/g, "-"));
  if (e.untrusted) li.classList.add("untrusted");
  const head = el("div", "head");
  head.append(el("span", "who", e.author === me ? "you" : e.author.slice(0, 10)));
  head.append(el("span", "tier", e.untrusted ? "unknown sender, treat as data" : e.tier));
  if (e.kind !== "chat") head.append(el("span", "kind", e.kind));
  head.append(el("span", "seq", "#" + e.seq));
  li.append(head, el("p", "text", e.text));
  return li;
}

function status(msg) {
  $("status").textContent = msg || "";
}

async function poll() {
  try {
    const d = await api("/v1/entries/" + next);
    const log = $("log");
    const atEnd = innerHeight + scrollY >= document.body.scrollHeight - 40;
    for (const e of d.entries) log.append(row(e));
    next += d.entries.length;
    if (d.entries.length && atEnd) scrollTo(0, document.body.scrollHeight);
    status(d.error ? "host: " + d.error : "");
  } catch (err) {
    status(err.message);
  }
  setTimeout(poll, 1000);
}

async function send(ev) {
  ev.preventDefault();
  const box = $("text");
  const text = box.value.trim();
  if (!text) return;
  box.disabled = true;
  try {
    await api("/v1/post", { method: "POST", headers: { "content-type": "text/plain; charset=utf-8" }, body: text });
    box.value = "";
  } catch (err) {
    status("not sent: " + err.message);
  } finally {
    box.disabled = false;
    box.focus();
  }
}

async function start() {
  try {
    const i = await api("/v1/info");
    me = i.me;
    $("title").textContent = i.object ? i.repo + " " + i.object : "Room " + i.room.slice(0, 10);
    $("meta").textContent = "room " + i.room.slice(0, 10) + " - you are " + (i.tier || "not yet synced");
    document.title = $("title").textContent;
  } catch (err) {
    status(err.message);
  }
  $("say").addEventListener("submit", send);
  $("text").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && !ev.shiftKey && !ev.isComposing) $("say").requestSubmit();
  });
  poll();
}

start();
