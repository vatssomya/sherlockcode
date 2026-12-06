(function () {
  "use strict";
  const btn = document.querySelector("[data-recompute]");
  if (!btn) return;
  btn.addEventListener("click", async () => {
    btn.disabled = true;
    btn.textContent = "Recalculating…";
    try {
      await Sherlock.api(`/api/cases/${btn.dataset.recompute}/readiness`, { method: "POST", body: {} });
      window.location.reload();
    } catch (e) { alert(e.message); btn.disabled = false; btn.textContent = "Recalculate"; }
  });
})();
