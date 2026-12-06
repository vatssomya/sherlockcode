(function () {
  "use strict";
  const { api, runTask, esc } = window.Sherlock;
  const root = document.querySelector("[data-archives]");
  if (!root) return;
  const project = root.dataset.project;
  const selected = root.dataset.selected;
  const focusLine = parseInt(root.dataset.line || "0", 10);
  const llm = root.dataset.llm === "1";
  const viewer = root.querySelector("[data-viewer]");
  const facts = root.querySelector("[data-facts]");
  const archiveLink = (p, line) => `/cases/${project}/archives?file=${encodeURIComponent(p)}${line ? `&line=${line}` : ""}`;

  function chips(list, linkFn) {
    if (!list || !list.length) return `<span class="muted">none</span>`;
    return `<div class="chips">${list.map((x) => linkFn ? `<a href="${linkFn(x)}">${esc(x)}</a>` : `<span>${esc(x)}</span>`).join("")}</div>`;
  }

  function summaryHtml(s) {
    if (!s) return "";
    const fns = (s.key_functions || []).map((k) => `<li><code>${esc(k.name || "")}</code> — ${esc(k.does || "")}</li>`).join("");
    const list = (title, arr) => arr && arr.length ? `<h4>${title}</h4><ul>${arr.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : "";
    return `<p><strong>Purpose:</strong> ${esc(s.purpose)}</p><p>${esc(s.summary)}</p>` +
      (fns ? `<h4>Important functions</h4><ul>${fns}</ul>` : "") +
      list("Inputs", s.inputs) + list("Outputs", s.outputs) + list("Interactions", s.interactions) +
      list("Security notes", s.security_notes) +
      `<p class="muted" style="font-size:.8rem">AI explanation${s._model ? " · " + esc(s._model) : ""}, grounded on the file facts.</p>`;
  }

  async function loadFile() {
    const fv = viewer.querySelector("[data-file-view]");
    let data;
    try { data = await api(`/api/cases/${project}/file?path=${encodeURIComponent(selected)}`); }
    catch (e) { fv.innerHTML = `<p class="flash flash-error">${esc(e.message)}</p>`; return; }
    const f = data.file;
    if (!f.analyzed) {
      fv.innerHTML = `<h2>${esc(f.path)}</h2><p class="notice">Not analysed: ${esc(f.skipped_reason || "skipped")}.</p>`;
      return;
    }
    const fl = data.facts || {};
    const findingLines = new Map((fl.findings || []).map((x) => [x.line_start, x]));
    const lines = (data.content || "").split("\n");
    const code = document.createElement("div");
    code.className = "codeview";
    lines.forEach((t, i) => {
      const n = i + 1;
      const row = document.createElement("div");
      row.className = "ln" + (findingLines.has(n) ? " hl" : "") + (n === focusLine ? " focus" : "");
      row.id = `L${n}`;
      const num = document.createElement("span");
      num.className = "n";
      num.textContent = n;
      const txt = document.createElement("span");
      txt.className = "t";
      txt.textContent = t;
      if (findingLines.has(n)) row.title = findingLines.get(n).title;
      row.append(num, txt);
      code.appendChild(row);
    });
    fv.innerHTML = `<div class="section-title"><h2 style="word-break:break-all">${esc(f.path)}</h2><span class="tech">${esc(f.language)} · ${esc(f.role)} · ${f.loc} lines</span></div>`;
    fv.appendChild(code);
    if (focusLine) setTimeout(() => document.getElementById(`L${focusLine}`)?.scrollIntoView({ block: "center" }), 50);

    const symbols = (fl.symbols || []).map((s) => `<li><a href="${archiveLink(selected, s.line_start)}"><code>${esc(s.qualname)}</code></a> <span class="muted">${esc(s.kind)}, L${s.line_start}</span></li>`).join("");
    const routes = (fl.routes || []).map((r) => `<li><code>${esc(r.method)} ${esc(r.path)}</code> <span class="muted">auth ${esc(r.auth)}</span></li>`).join("");
    const findings = (fl.findings || []).map((x) => `<li><span class="sev sev-${esc(x.severity)}">${esc(x.severity)}</span> <a href="/findings/${x.id}">${esc(x.title)}</a> <span class="muted">L${x.line_start}</span></li>`).join("");
    const calledBy = (fl.called_by || []).map((c) => `<li><a href="${archiveLink(c.src_file, c.line)}">${esc(c.src_file)}:${c.line}</a> <span class="muted">${esc(c.src_symbol)} → ${esc(c.dst_symbol)}</span></li>`).join("");
    facts.innerHTML = `
      <section class="panel"><h3>Explanation</h3><div data-summary>${data.summary ? summaryHtml(data.summary) : `<p class="muted">${llm ? "No explanation yet." : "AI is offline — the facts below come from static analysis."}</p>`}</div>
        <button class="btn btn-ai btn-sm" type="button" data-explain ${llm ? "" : "disabled"}>${data.summary ? "Regenerate" : "Explain this file"}</button></section>
      <section class="panel"><h3>Security evidence</h3>${findings ? `<ul class="evidence-list">${findings}</ul>` : `<p class="muted">No findings in this file.</p>`}</section>
      <section class="panel"><h3>Functions &amp; classes</h3>${symbols ? `<ul style="padding-left:16px; margin:0">${symbols}</ul>` : `<p class="muted">None found.</p>`}</section>
      ${routes ? `<section class="panel"><h3>Routes defined here</h3><ul style="padding-left:16px; margin:0">${routes}</ul></section>` : ""}
      <section class="panel"><h3>Dependencies</h3><h4>Imports (project files)</h4>${chips(fl.imports, (p) => archiveLink(p))}
        <h4>External packages</h4>${chips(fl.external)}<h4>Used by</h4>${chips(fl.used_by, (p) => archiveLink(p))}
        ${calledBy ? `<h4>Called from</h4><ul style="padding-left:16px; margin:0; font-size:.85rem">${calledBy}</ul>` : ""}</section>`;

    facts.querySelector("[data-explain]").addEventListener("click", async (ev) => {
      const btn = ev.currentTarget;
      const box = facts.querySelector("[data-summary]");
      btn.disabled = true;
      try {
        const res = await runTask(`/api/cases/${project}/explain`, { path: selected, force: !!data.summary },
          (t) => { btn.textContent = `Reading the file… ${Math.round(t.elapsed)}s`; });
        if (!res.ok) throw new Error(res.error);
        box.innerHTML = summaryHtml(res.summary);
        btn.textContent = "Regenerate";
      } catch (e) {
        box.insertAdjacentHTML("beforeend", `<p class="flash flash-error">${esc(e.message)}</p>`);
        btn.textContent = "Try again";
      } finally { btn.disabled = false; }
    });
  }

  if (selected) loadFile();

  const projBtn = root.querySelector("[data-explain-project]");
  if (projBtn) projBtn.addEventListener("click", async () => {
    const out = root.querySelector("[data-project-explain-out]");
    projBtn.disabled = true;
    try {
      const res = await runTask(`/api/cases/${project}/explain`, { target: "project", force: true },
        (t) => { projBtn.textContent = `Reading the project… ${Math.round(t.elapsed)}s`; });
      if (!res.ok) throw new Error(res.error);
      window.location.reload();
    } catch (e) {
      out.innerHTML = `<p class="flash flash-error">${esc(e.message)}</p>`;
      projBtn.disabled = false;
      projBtn.textContent = "Try again";
    }
  });

  const searchForm = document.querySelector("[data-search-form]");
  const results = root.querySelector("[data-search-results]");
  searchForm?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const q = searchForm.querySelector("input").value.trim();
    if (!q) { results.hidden = true; return; }
    const hits = await api(`/api/cases/${project}/search?q=${encodeURIComponent(q)}`);
    results.hidden = false;
    results.innerHTML = `<li class="muted">${hits.length} result(s) for “${esc(q)}”</li>` + hits.map((h) =>
      `<li><a href="${archiveLink(h.file, h.line_start)}">${esc(h.file)}:${h.line_start}</a>${h.symbol ? ` <span class="muted">${esc(h.symbol)}</span>` : ""}</li>`).join("");
  });
})();
