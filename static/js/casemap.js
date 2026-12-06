/* Case Map: layered architecture graph drawn from extracted relationships. */
(function () {
  "use strict";
  const { api, esc } = window.Sherlock;
  const wrap = document.querySelector("[data-casemap]");
  if (!wrap) return;
  const project = wrap.dataset.project;
  const detail = document.querySelector("[data-node-detail]");
  const filterSel = document.querySelector("[data-layer-filter]");
  const NS = "http://www.w3.org/2000/svg";
  const W = 172, H = 48, GAP_X = 22, GAP_Y = 70, PAD = 30, LABEL_W = 150;
  const sevColour = { critical: "#E5534B", high: "#E8833A", medium: "#D8C04A", low: "#6EA8E0", info: "#8A93A6" };
  let graph, svg, focus = null;

  function el(name, attrs, parent) {
    const e = document.createElementNS(NS, name);
    Object.entries(attrs || {}).forEach(([k, v]) => e.setAttribute(k, v));
    if (parent) parent.appendChild(e);
    return e;
  }

  function visibleNodes() {
    const mode = filterSel.value;
    return graph.nodes.filter((n) => {
      if (mode === "security") return n.findings > 0 || n.kind !== "file";
      if (mode === "connected") return n.connected;
      return true;
    });
  }

  function draw() {
    const nodes = visibleNodes();
    const ids = new Set(nodes.map((n) => n.id));
    const width = Math.max(wrap.clientWidth - 2, 900);
    const perRow = Math.max(2, Math.floor((width - LABEL_W - PAD * 2 + GAP_X) / (W + GAP_X)));
    const pos = {};
    let y = PAD;
    const layerRows = [];
    graph.layers.forEach((layer) => {
      const inLayer = nodes.filter((n) => n.layer === layer.key).sort((a, b) => (b.findings - a.findings) || a.id.localeCompare(b.id));
      if (!inLayer.length) return;
      const rows = Math.ceil(inLayer.length / perRow);
      layerRows.push({ label: layer.label, y, h: rows * (H + 18) - 18 });
      inLayer.forEach((n, i) => {
        const r = Math.floor(i / perRow), c = i % perRow;
        pos[n.id] = { x: LABEL_W + PAD + c * (W + GAP_X), y: y + r * (H + 18), n };
      });
      y += rows * (H + 18) - 18 + GAP_Y;
    });
    const height = y - GAP_Y + PAD + 10;
    wrap.innerHTML = "";
    svg = el("svg", { width, height, viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": "Case Map of project components" }, wrap);
    layerRows.forEach((l) => {
      el("line", { x1: PAD, x2: width - PAD, y1: l.y - GAP_Y / 2 + 6, y2: l.y - GAP_Y / 2 + 6, stroke: "#1E2942" }, svg);
      const t = el("text", { x: PAD, y: l.y + H / 2 + 4, class: "layer-label" }, svg);
      t.textContent = l.label;
    });
    const edgeG = el("g", {}, svg);
    graph.edges.forEach((e) => {
      const a = pos[e.source], b = pos[e.target];
      if (!a || !b || !ids.has(e.source) || !ids.has(e.target)) return;
      let d;
      if (Math.abs(a.y - b.y) < 2) {
        const x1 = a.x + W / 2, x2 = b.x + W / 2, yy = a.y;
        d = `M${x1},${yy} C${x1},${yy - 34} ${x2},${yy - 34} ${x2},${yy}`;
      } else {
        const down = b.y > a.y;
        const x1 = a.x + W / 2, y1 = down ? a.y + H : a.y, x2 = b.x + W / 2, y2 = down ? b.y : b.y + H;
        const my = (y1 + y2) / 2;
        d = `M${x1},${y1} C${x1},${my} ${x2},${my} ${x2},${y2}`;
      }
      const p = el("path", { d, class: `edge ${e.kind}`, "data-s": e.source, "data-t": e.target }, edgeG);
      el("title", {}, p).textContent = `${e.source} ${e.kind === "http" ? "requests" : e.kind === "uses" ? "uses" : e.kind + "s"} ${e.target}`;
    });
    Object.values(pos).forEach(({ x, y: yy, n }) => {
      const g = el("g", { class: `node ${n.kind === "external" ? "ext" : n.kind === "database" ? "db" : ""}`, transform: `translate(${x},${yy})`, tabindex: 0, role: "button", "data-id": n.id, "aria-label": n.id }, svg);
      el("rect", { width: W, height: H, rx: 7 }, g);
      const label = n.label.length > 22 ? n.label.slice(0, 21) + "…" : n.label;
      el("text", { x: 10, y: 19 }, g).textContent = label;
      const sub = n.kind === "file" ? `${n.role}${n.routes ? ` · ${n.routes} route${n.routes > 1 ? "s" : ""}` : ""}` : (n.packages || []).join(", ");
      el("text", { x: 10, y: 36, class: "sub" }, g).textContent = sub.length > 28 ? sub.slice(0, 27) + "…" : sub;
      if (n.findings) {
        el("circle", { cx: W - 14, cy: 14, r: 10, fill: sevColour[n.worst] || "#8A93A6" }, g);
        const t = el("text", { x: W - 14, y: 18, "text-anchor": "middle", style: "fill:#10131A; font-weight:700; font-size:11px" }, g);
        t.textContent = n.findings;
      }
      el("title", {}, g).textContent = n.path || n.label;
      g.addEventListener("click", () => select(n.id));
      g.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); select(n.id); } });
    });
    if (focus) select(focus, true);
  }

  function select(id, keep) {
    focus = (focus === id && !keep) ? null : id;
    const nodes = svg.querySelectorAll(".node");
    const edges = svg.querySelectorAll(".edge");
    if (!focus) {
      nodes.forEach((n) => n.classList.remove("dim", "focus"));
      edges.forEach((e) => e.classList.remove("dim", "hot"));
      detail.innerHTML = `<p class="muted">Select a box to see what it connects to.</p>`;
      return;
    }
    const near = new Set([focus]);
    const out = [], inc = [];
    graph.edges.forEach((e) => {
      if (e.source === focus) { near.add(e.target); out.push(e); }
      if (e.target === focus) { near.add(e.source); inc.push(e); }
    });
    nodes.forEach((n) => { n.classList.toggle("dim", !near.has(n.dataset.id)); n.classList.toggle("focus", n.dataset.id === focus); });
    edges.forEach((e) => {
      const hot = e.dataset.s === focus || e.dataset.t === focus;
      e.classList.toggle("hot", hot);
      e.classList.toggle("dim", !hot);
    });
    const node = graph.nodes.find((n) => n.id === focus);
    const link = (id) => {
      const n = graph.nodes.find((x) => x.id === id);
      return n && n.kind === "file" ? `<a href="/cases/${project}/archives?file=${encodeURIComponent(id)}">${esc(id)}</a>` : esc(n ? n.label : id);
    };
    const verb = { import: "imports", call: "calls", http: "sends HTTP requests to", uses: "uses" };
    detail.innerHTML = `<h3>${node.kind === "file" ? link(node.id) : esc(node.label)}</h3>
      <p class="muted">${node.kind === "file" ? `${esc(node.role)} · ${esc(node.language)} · ${node.loc} lines · ${node.findings} open findings` : esc((node.packages || []).join(", "))}</p>
      <div class="grid grid-2"><div><h4>Depends on</h4><ul>${out.map((e) => `<li>${verb[e.kind] || e.kind} ${link(e.target)}</li>`).join("") || "<li class='muted'>nothing</li>"}</ul></div>
      <div><h4>Used by</h4><ul>${inc.map((e) => `<li>${link(e.source)} ${verb[e.kind] || e.kind} it</li>`).join("") || "<li class='muted'>nothing</li>"}</ul></div></div>`;
  }

  api(`/api/cases/${project}/graph`).then((g) => {
    graph = g;
    if (!g.nodes.length) {
      wrap.innerHTML = `<p class="empty" style="margin:20px">No Python or JavaScript files to map.</p>`;
      return;
    }
    draw();
    let t;
    window.addEventListener("resize", () => { clearTimeout(t); t = setTimeout(draw, 200); });
  }).catch((e) => { wrap.innerHTML = `<p class="flash flash-error" style="margin:20px">${esc(e.message)}</p>`; });
  filterSel.addEventListener("change", draw);
  document.querySelector("[data-reset-focus]").addEventListener("click", () => { focus = null; draw(); });
})();
