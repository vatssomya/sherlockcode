(function () {
  "use strict";
  const table = document.querySelector("[data-findings]");
  if (!table) return;
  const filters = document.querySelectorAll("[data-filter]");
  const count = document.querySelector("[data-filter-count]");
  const empty = document.querySelector("[data-filter-empty]");
  const params = new URLSearchParams(window.location.search);
  filters.forEach((f) => { if (params.get(f.dataset.filter)) f.value = params.get(f.dataset.filter); });

  function apply() {
    const v = {};
    filters.forEach((f) => { v[f.dataset.filter] = f.value.trim().toLowerCase(); });
    let shown = 0;
    table.querySelectorAll("tbody tr").forEach((tr) => {
      const ok = (!v.severity || tr.dataset.severity === v.severity) &&
        (!v.category || tr.dataset.category === v.category) &&
        (!v.status || tr.dataset.status === v.status) &&
        (!v.ai || tr.dataset.ai === v.ai) &&
        (!v.text || tr.dataset.text.includes(v.text));
      tr.hidden = !ok;
      if (ok) shown++;
    });
    count.textContent = `${shown} shown`;
    empty.hidden = shown !== 0;
  }
  filters.forEach((f) => f.addEventListener("input", apply));
  apply();
})();
