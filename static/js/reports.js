(function () {
  "use strict";
  const btn = document.querySelector("[data-generate-report]");
  if (!btn) return;
  btn.addEventListener("click", async () => {
    btn.disabled = true;
    btn.textContent = "Writing the report…";
    try {
      await Sherlock.api(`/api/cases/${btn.dataset.generateReport}/reports`, { method: "POST", body: {} });
      window.location.reload();
    } catch (e) {
      document.querySelector("[data-report-out]").innerHTML = `<p class="flash flash-error">${Sherlock.esc(e.message)}</p>`;
      btn.disabled = false;
      btn.textContent = "Generate report";
    }
  });
})();
