// SPDX-License-Identifier: MIT
// hwwatch web UI: loads the alert history, then follows /api/stream (SSE).
"use strict";

(() => {
  const body = document.body;
  const maxItems = Number(body.dataset.history) || 1000;

  const STR = {
    connecting: "Connecting…", live: "Live", reconnecting: "Reconnecting…", paused: "Paused",
    critical: "Critical", warning: "Warning", notice: "Notice", info: "Info",
    pause: "Pause", resume: "Resume",
    pending: (n) => `${n} new alert${n === 1 ? "" : "s"} while paused`,
    footer: (shown, total) => `Showing ${shown} of ${total} alerts · keeps the last ${maxItems}`,
    footerGroups: (groups, shown, total) => `${groups} group${groups === 1 ? "" : "s"} · ${shown} of ${total} alerts · keeps the last ${maxItems}`,
    repeated: (n) => `×${n}`,
  };

  // Full class strings, so the Tailwind build can find them.
  const SEV = {
    critical: { bar: "bg-red-500", badge: "bg-red-50 text-red-700 ring-red-600/20 dark:bg-red-500/10 dark:text-red-400 dark:ring-red-500/30", flash: "bg-red-50 dark:bg-red-500/10" },
    warning: { bar: "bg-amber-500", badge: "bg-amber-50 text-amber-800 ring-amber-600/20 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-500/30", flash: "bg-amber-50 dark:bg-amber-500/10" },
    notice: { bar: "bg-sky-500", badge: "bg-sky-50 text-sky-700 ring-sky-600/20 dark:bg-sky-500/10 dark:text-sky-300 dark:ring-sky-500/30", flash: "bg-sky-50 dark:bg-sky-500/10" },
    info: { bar: "bg-zinc-300 dark:bg-zinc-700", badge: "bg-zinc-50 text-zinc-600 ring-zinc-500/20 dark:bg-zinc-800 dark:text-zinc-300 dark:ring-zinc-600/40", flash: "bg-zinc-100 dark:bg-zinc-800" },
  };
  const STATUS = {
    connecting: "bg-zinc-400",
    live: "bg-emerald-500 animate-pulse",
    reconnecting: "bg-amber-500",
    paused: "bg-amber-500",
  };

  const $ = (id) => document.getElementById(id);
  const el = {
    list: $("alerts"), empty: $("empty"), footer: $("footer"), pending: $("pending"),
    search: $("search"), category: $("category"), group: $("group"), pause: $("pause"), pauseText: $("pause-text"),
    statusDot: $("status-dot"), statusText: $("status-text"), row: $("row"),
  };

  // ---------------------------------------------------------------- state
  let alerts = []; // newest first
  const ids = new Set();
  let lastID = 0;
  let started = null; // daemon start time, from the stream's hello event
  let paused = false;
  let queued = []; // alerts received while paused, oldest first
  let es = null;
  const filter = { sev: new Set(), cat: "", q: "" };

  // Grouping: alerts with the same key share one row. The severity is always
  // part of the key, so a critical alert is never hidden behind an info one.
  const baseTitle = (a) => a.title.replace(/ \((?:repeated \d+×|\d+ changes) in [^()]*\)$/, "");
  const GROUP = {
    device: (a) => a.device || a.category,
    event: (a) => `${a.category}|${baseTitle(a).replace(/\d+(?:\.\d+)?/g, "#")}`, // any device, any value
    alert: (a) => `${a.category}|${a.device || ""}|${baseTitle(a)}`,
  };
  const GROUP_KEY = "hwwatch-group";
  const maxMembers = 100; // rows shown when a group is expanded
  let group = "";
  try {
    const g = localStorage.getItem(GROUP_KEY);
    if (Object.hasOwn(GROUP, g)) group = g;
  } catch { /* storage disabled */ }
  const expanded = new Set(); // keys of the open groups

  const timeFmt = new Intl.DateTimeFormat("en", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
  const dateFmt = new Intl.DateTimeFormat("en", { day: "2-digit", month: "short" });
  const fullFmt = new Intl.DateTimeFormat("en", { dateStyle: "full", timeStyle: "medium" });


  // ---------------------------------------------------------------- render
  function matches(a) {
    if (filter.sev.size && !filter.sev.has(a.severity)) return false;
    if (filter.cat && a.category !== filter.cat) return false;
    if (filter.q) {
      const hay = `${a.title} ${a.detail || ""} ${a.device || ""} ${a.category}`.toLowerCase();
      if (!hay.includes(filter.q)) return false;
    }
    return true;
  }

  function renderRow(a, fresh, onClick) {
    const li = el.row.content.firstElementChild.cloneNode(true);
    const s = SEV[a.severity] || SEV.info;
    li.dataset.id = a.id;
    li.querySelector(".bar").className += " " + s.bar;

    const d = new Date(a.time);
    const t = li.querySelector("time");
    t.dateTime = a.time;
    t.title = fullFmt.format(d);
    t.textContent = d.toDateString() === new Date().toDateString() ? timeFmt.format(d) : `${dateFmt.format(d)} ${timeFmt.format(d)}`;

    const sev = li.querySelector(".sev");
    sev.textContent = STR[a.severity] || a.severity;
    sev.className += " " + s.badge;

    li.querySelector(".cat").textContent = a.category;
    const dev = li.querySelector(".dev");
    if (a.device) dev.textContent = a.device; else dev.remove();
    if (a.repeats) {
      const r = li.querySelector(".rep");
      r.textContent = STR.repeated(a.repeats);
      r.classList.remove("hidden");
    }
    li.querySelector(".title").textContent = a.title;
    const det = li.querySelector(".detail");
    if (a.detail) det.textContent = a.detail; else det.remove();

    // Click expands the detail line (long kernel messages, addresses...).
    li.addEventListener("click", () => {
      if (window.getSelection().toString()) return; // let people select text
      if (onClick) return onClick();
      det.classList.toggle("truncate");
      det.classList.toggle("whitespace-pre-wrap");
      det.classList.toggle("break-all");
    });

    if (fresh) {
      const cls = s.flash.split(" ");
      li.classList.add(...cls);
      setTimeout(() => li.classList.remove(...cls), 1500);
    }
    return li;
  }

  function renderGroups() {
    const groups = new Map(); // in order of the latest alert
    let shown = 0;
    for (const a of alerts) {
      if (!matches(a)) continue;
      shown++;
      const key = `${a.severity}|${GROUP[group](a)}`;
      const g = groups.get(key);
      if (g) g.push(a); else groups.set(key, [a]);
    }
    const frag = document.createDocumentFragment();
    for (const [key, list] of groups) {
      if (list.length === 1) {
        frag.appendChild(renderRow(list[0], false));
        continue;
      }
      const open = expanded.has(key);
      const li = renderRow(list[0], false, () => {
        if (open) expanded.delete(key); else expanded.add(key);
        renderAll();
      });
      li.setAttribute("aria-expanded", String(open));
      const rep = li.querySelector(".rep");
      // A summary row already stands for several events.
      const events = list.reduce((n, a) => n + (a.repeats || 1), 0);
      rep.textContent = `${STR.repeated(events)} ${open ? "▾" : "▸"}`;
      rep.classList.remove("hidden");
      frag.appendChild(li);
      if (!open) continue;
      for (const a of list.slice(0, maxMembers)) {
        const m = renderRow(a, false);
        m.classList.add("bg-zinc-50", "dark:bg-zinc-950");
        frag.appendChild(m);
      }
    }
    el.list.replaceChildren(frag);
    renderMeta(shown);
    el.footer.textContent = STR.footerGroups(groups.size, shown, alerts.length);
  }

  let renderTimer = null;
  function renderSoon() { // many alerts may arrive at once
    if (renderTimer) return;
    renderTimer = setTimeout(() => { renderTimer = null; renderAll(); }, 250);
  }

  function renderAll() {
    if (group) return renderGroups();
    const frag = document.createDocumentFragment();
    let shown = 0;
    for (const a of alerts) {
      if (!matches(a)) continue;
      frag.appendChild(renderRow(a, false));
      shown++;
    }
    el.list.replaceChildren(frag);
    renderMeta(shown);
  }

  function renderMeta(shown) {
    if (shown === undefined) shown = el.list.childElementCount;
    el.empty.classList.toggle("hidden", shown > 0);
    el.footer.textContent = STR.footer(shown, alerts.length);

    const counts = { critical: 0, warning: 0, notice: 0, info: 0 };
    const cats = new Set();
    for (const a of alerts) {
      counts[a.severity] = (counts[a.severity] || 0) + 1;
      cats.add(a.category);
    }
    for (const [k, v] of Object.entries(counts)) {
      const n = document.querySelector(`[data-count="${k}"]`);
      if (n) n.textContent = v.toLocaleString("en");
    }
    syncCategories(cats);
  }

  function syncCategories(cats) {
    const have = new Set([...el.category.options].map((o) => o.value));
    const missing = [...cats].filter((c) => !have.has(c));
    if (!missing.length) return;
    const all = [...new Set([...have, ...cats])].filter(Boolean).sort();
    const cur = el.category.value;
    while (el.category.options.length > 1) el.category.remove(1);
    for (const c of all) el.category.add(new Option(c, c));
    el.category.value = cur;
  }

  // ---------------------------------------------------------------- data
  function add(a, live) {
    if (ids.has(a.id)) return;
    ids.add(a.id);
    lastID = Math.max(lastID, a.id);
    alerts.unshift(a);
    while (alerts.length > maxItems) {
      const old = alerts.pop();
      ids.delete(old.id);
      const n = el.list.querySelector(`[data-id="${old.id}"]`);
      if (n) n.remove();
    }
    if (!live) return; // load() renders everything at the end
    if (group) return renderSoon();
    if (matches(a)) el.list.prepend(renderRow(a, true));
    renderMeta();
  }

  function onAlert(a) {
    if (paused) {
      queued.push(a);
      el.pending.textContent = STR.pending(queued.length);
      el.pending.classList.remove("hidden");
      return;
    }
    add(a, true);
  }

  function clearQueue() {
    queued = [];
    el.pending.classList.add("hidden");
  }

  async function load() {
    const r = await fetch("/api/alerts", { cache: "no-store" });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const list = await r.json(); // newest first
    alerts = [];
    ids.clear();
    lastID = 0;
    clearQueue(); // the list already has them; after a daemon restart their ids are stale
    for (let i = list.length - 1; i >= 0; i--) add(list[i], false);
    renderAll();
  }

  function setStatus(s) {
    el.statusDot.className = "size-2 rounded-full " + STATUS[s];
    el.statusText.textContent = STR[s];
  }

  function connect() {
    if (es) es.close();
    es = new EventSource(`/api/stream?since=${lastID}`);
    es.addEventListener("hello", (e) => {
      const h = JSON.parse(e.data);
      if (started && h.started !== started) {
        // The daemon restarted: ids start over, so reload everything.
        started = h.started;
        load().then(connect).catch(retry);
        return;
      }
      started = h.started;
      setStatus(paused ? "paused" : "live");
    });
    es.addEventListener("alert", (e) => onAlert(JSON.parse(e.data)));
    es.onerror = () => setStatus("reconnecting"); // EventSource retries on its own
  }

  function retry() {
    setStatus("reconnecting");
    setTimeout(() => load().then(connect).catch(retry), 3000);
  }

  // ---------------------------------------------------------------- controls
  for (const b of document.querySelectorAll(".sev-card")) {
    b.addEventListener("click", () => {
      const s = b.dataset.sev;
      if (filter.sev.has(s)) filter.sev.delete(s); else filter.sev.add(s);
      b.setAttribute("aria-pressed", String(filter.sev.has(s)));
      renderAll();
    });
  }

  let searchTimer;
  el.search.addEventListener("input", () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      filter.q = el.search.value.trim().toLowerCase();
      renderAll();
    }, 120);
  });

  el.category.addEventListener("change", () => {
    filter.cat = el.category.value;
    renderAll();
  });

  el.group.value = group;
  el.group.addEventListener("change", () => {
    group = el.group.value;
    expanded.clear();
    try { localStorage.setItem(GROUP_KEY, group); } catch { /* until reload */ }
    renderAll();
  });

  el.pause.addEventListener("click", () => {
    paused = !paused;
    el.pause.setAttribute("aria-pressed", String(paused));
    el.pauseText.textContent = paused ? STR.resume : STR.pause;
    if (!paused) {
      for (const a of queued) add(a, true);
      clearQueue();
    }
    if (es && es.readyState === EventSource.OPEN) setStatus(paused ? "paused" : "live");
  });

  for (const b of document.querySelectorAll("[data-theme]")) {
    b.addEventListener("click", () => window.hwwTheme.set(b.dataset.theme));
  }
  window.hwwTheme.apply(); // marks the active button, now that it exists

  document.addEventListener("keydown", (e) => {
    if (e.key === "/" && document.activeElement !== el.search) {
      e.preventDefault();
      el.search.focus();
    }
  });

  load().then(connect).catch(retry);
})();
