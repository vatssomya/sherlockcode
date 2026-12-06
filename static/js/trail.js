/* "Follow the trail" for a route: handler → callees → data access, from the code graph. */
(function () {
  "use strict";
  const { api, esc } = window.Sherlock;

  function render(node, project) {
    const link = (file, line) => `<a href="/cases/${project}/archives?file=${encodeURIComponent(file)}&line=${line || 1}">${esc(file)}:${line || "?"}</a>`;
    let html = `<li><code>${esc(node.symbol)}</code> <span class="loc">${link(node.file, node.line_start)}</span>`;
    (node.db || []).slice(0, 3).forEach((d) => { html += `<div class="muted" style="font-size:.8rem">data access ${link(node.file, d.line)}: <code>${esc(d.code)}</code></div>`; });
    (node.findings || []).forEach((f) => { html += `<div><span class="sev sev-${esc(f.severity)}">${esc(f.severity)}</span> <a href="/findings/${f.id}">${esc(f.title)}</a></div>`; });
    if (node.children && node.children.length) html += `<ul>${node.children.map((c) => render(c, project)).join("")}</ul>`;
    return html + "</li>";
  }

  document.querySelectorAll("[data-trail-route]").forEach((btn) => btn.addEventListener("click", async () => {
    const out = btn.parentElement.querySelector("[data-trail-out]");
    if (out.dataset.loaded) { out.hidden = !out.hidden; return; }
    btn.disabled = true;
    try {
      const t = await api(`/api/cases/${btn.dataset.project}/trail/${btn.dataset.trailRoute}`);
      const r = t.route;
      out.innerHTML = `<div class="panel panel-quiet" style="margin-top:8px; font-size:.85rem">
        <div><code>${esc(r.method)} ${esc(r.path)}</code> · auth ${esc(r.auth)} · authorization ${esc(r.authz)} · rate limit ${esc(r.rate_limit)}</div>
        <ul style="padding-left:18px; margin:6px 0 0">${render(t.tree, btn.dataset.project)}</ul></div>`;
      out.dataset.loaded = "1";
    } catch (e) {
      out.textContent = e.message;
    } finally { btn.disabled = false; }
  }));
})();
