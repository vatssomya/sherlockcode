(function () {
  "use strict";
  const wrap = document.querySelector("[data-job]");
  if (!wrap) return;
  const jobId = wrap.dataset.job;
  const assistantBtn = wrap.querySelector("[data-open-assistant]");
  const openBtn = wrap.querySelector("[data-open-case]");
  const outcome = wrap.querySelector("[data-outcome]");

  async function poll() {
    let job;
    try { job = await Sherlock.api(`/api/jobs/${jobId}`); } catch (e) { setTimeout(poll, 3000); return; }
    (job.stages_json || []).forEach((s) => {
      const li = wrap.querySelector(`[data-stage="${s.key}"]`);
      if (!li) return;
      li.className = `stage ${s.status}`;
      li.querySelector("[data-detail]").textContent = s.detail || "";
    });
    if (job.index_ready) assistantBtn.hidden = false;
    if (job.status === "complete" || job.status === "partial") {
      openBtn.hidden = false;
      return;
    }
    if (job.status === "failed" || job.status === "interrupted") {
      outcome.innerHTML = "";
      const div = document.createElement("div");
      div.className = "flash flash-error";
      div.setAttribute("role", "alert");
      div.textContent = job.error || "The investigation failed.";
      outcome.appendChild(div);
      return;
    }
    setTimeout(poll, 1200);
  }
  poll();
})();
