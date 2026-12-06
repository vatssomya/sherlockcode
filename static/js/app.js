/* Sherlock Code — shared client helpers and the investigation assistant. */
(function () {
  "use strict";
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";

  function esc(s) {
    return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  async function api(url, opts = {}) {
    const init = { method: opts.method || "GET", headers: { "X-CSRF-Token": csrf, Accept: "application/json" } };
    if (opts.body !== undefined) {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(opts.body);
    }
    const res = await fetch(url, init);
    let data = null;
    try { data = await res.json(); } catch (_) { /* non-JSON */ }
    if (!res.ok) throw new Error((data && (data.error || data.message)) || `Request failed (${res.status})`);
    return data;
  }

  /* Start a background task and poll until it finishes. */
  async function runTask(url, body, onTick) {
    const start = await api(url, { method: "POST", body: body || {} });
    const id = start.task;
    for (;;) {
      await new Promise((r) => setTimeout(r, 1500));
      const t = await api(`/api/tasks/${id}`);
      if (onTick) onTick(t);
      if (t.status === "done") return t.result;
      if (t.status === "failed") throw new Error(t.error || "Task failed");
    }
  }

  function colourDiffs(root) {
    (root || document).querySelectorAll("[data-diff]").forEach((el) => {
      if (el.dataset.coloured) return;
      const lines = el.textContent.split("\n");
      el.textContent = "";
      lines.forEach((l) => {
        const d = document.createElement("div");
        d.textContent = l || " ";
        if (l.startsWith("+") && !l.startsWith("+++")) d.className = "add";
        else if (l.startsWith("-") && !l.startsWith("---")) d.className = "del";
        else if (l.startsWith("@@")) d.className = "hunk";
        el.appendChild(d);
      });
      el.dataset.coloured = "1";
    });
  }

  function storage(key, value) {
    try {
      if (value === undefined) return window.localStorage.getItem(key);
      window.localStorage.setItem(key, value);
    } catch (_) { return null; }
    return null;
  }

  /* ---------------- assistant ---------------- */
  function initChat(container, project, pageContext, sessionKey, initialSession) {
    const log = container.querySelector("[data-chat-log]");
    const form = container.querySelector("[data-chat-form]");
    const textarea = form.querySelector("textarea");
    let session = initialSession || storage(sessionKey) || null;
    let busy = false;

    function addUser(text) {
      const div = document.createElement("div");
      div.className = "msg user";
      div.innerHTML = `<div class="bubble">${esc(text)}</div>`;
      log.appendChild(div);
    }

    function addAssistant(res) {
      const div = document.createElement("div");
      div.className = "msg assistant";
      const actions = (res.actions || []).map((a) => {
        if (a.kind === "open_finding") return `<a class="btn btn-sm" href="/findings/${a.finding_id}">${esc(a.label)}</a>`;
        if (a.kind === "open") return `<a class="btn btn-sm" href="${esc(a.url)}">${esc(a.label)}</a>`;
        if (a.kind === "trail") return `<a class="btn btn-sm" href="/cases/${project}/attack-surface">${esc(a.label)}</a>`;
        if (a.kind === "fix") return `<a class="btn btn-sm btn-primary" href="/findings/${a.finding_id}#solution" data-autofix="${a.finding_id}">${esc(a.label)}</a>`;
        return "";
      }).join(" ");
      const meta = [
        res.ai_used ? "AI + repository index" : "answered from the index",
        res.unverified ? `<span class="pill pill-warn">${res.unverified} unverified reference(s)</span>` : "",
        !res.ai_used && res.ai_note ? `<span>AI: ${esc(res.ai_note)}</span>` : "",
        res.sources && res.sources.length ? `<span>${res.sources.length} context item(s) retrieved</span>` : "",
      ].filter(Boolean).join(" ");
      // res.html is rendered server-side from escaped markdown — safe to insert.
      div.innerHTML = `<div class="bubble">${res.html}</div>` +
        (actions ? `<div class="btn-row" style="margin-top:8px">${actions}</div>` : "") +
        `<div class="meta">${meta}</div>`;
      log.appendChild(div);
    }

    async function ask(q) {
      if (busy || !q.trim()) return;
      busy = true;
      addUser(q);
      const wait = document.createElement("div");
      wait.className = "msg assistant";
      wait.innerHTML = `<div class="bubble thinking">Looking through the evidence…</div>`;
      log.appendChild(wait);
      log.scrollTop = log.scrollHeight;
      try {
        const res = await runTask(`/api/cases/${project}/chat`, { question: q, session_id: session, page: pageContext },
          (t) => { wait.querySelector(".bubble").textContent = `Looking through the evidence… ${Math.round(t.elapsed)}s`; });
        wait.remove();
        session = res.session_id;
        storage(sessionKey, String(session));
        addAssistant(res);
      } catch (e) {
        wait.querySelector(".bubble").textContent = `The assistant could not answer: ${e.message}`;
      } finally {
        busy = false;
        log.scrollTop = log.scrollHeight;
      }
    }

    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      const q = textarea.value;
      textarea.value = "";
      ask(q);
    });
    textarea.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" && !ev.shiftKey) { ev.preventDefault(); form.requestSubmit(); }
    });
    container.querySelectorAll("[data-suggest]").forEach((b) => b.addEventListener("click", () => ask(b.textContent.trim())));
    return { ask };
  }

  document.addEventListener("DOMContentLoaded", () => {
    colourDiffs();
    document.querySelectorAll("form[data-confirm]").forEach((f) =>
      f.addEventListener("submit", (ev) => { if (!window.confirm(f.dataset.confirm)) ev.preventDefault(); }));

    const drawer = document.getElementById("chat-drawer");
    if (drawer) {
      let page = {};
      try { page = JSON.parse(drawer.dataset.page || "{}"); } catch (_) { page = {}; }
      const project = drawer.dataset.project;
      initChat(drawer, project, page, `sherlock-chat-${project}`);
      const toggle = document.querySelector("[data-open-chat]");
      const open = () => { drawer.classList.add("open"); drawer.querySelector("textarea").focus(); toggle.hidden = true; };
      const close = () => { drawer.classList.remove("open"); toggle.hidden = false; toggle.focus(); };
      toggle.addEventListener("click", open);
      drawer.querySelector("[data-close-chat]").addEventListener("click", close);
      document.addEventListener("keydown", (ev) => { if (ev.key === "Escape" && drawer.classList.contains("open")) close(); });
    }
    const standalone = document.querySelector("[data-chat-standalone]");
    if (standalone) {
      const project = standalone.dataset.project;
      initChat(standalone, project, { view: "assistant" }, `sherlock-chat-${project}`, standalone.dataset.session || null);
      const log = standalone.querySelector("[data-chat-log]");
      log.scrollTop = log.scrollHeight;
    }
  });

  window.Sherlock = { api, runTask, esc, colourDiffs, storage };
})();
