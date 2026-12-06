(function () {
  "use strict";
  const btn = document.querySelector("[data-recheck-llm]");
  if (!btn) return;
  btn.addEventListener("click", async () => {
    const out = document.querySelector("[data-llm-result]");
    out.textContent = "Checking…";
    try {
      const r = await Sherlock.api("/api/llm/status");
      out.textContent = r.available ? `Available: ${r.note}` : r.note;
      if (r.available) setTimeout(() => window.location.reload(), 800);
    } catch (e) { out.textContent = e.message; }
  });
})();
