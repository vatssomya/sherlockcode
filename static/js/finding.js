(function () {
  "use strict";
  const { api, runTask, esc } = window.Sherlock;

  document.querySelectorAll("[data-triage]").forEach((btn) => btn.addEventListener("click", async () => {
    const box = document.querySelector("[data-ai-box]");
    btn.disabled = true;
    const label = btn.textContent;
    try {
      const res = await runTask(`/api/findings/${btn.dataset.triage}/triage`, {},
        (t) => { btn.textContent = `Triaging… ${Math.round(t.elapsed)}s`; });
      if (!res.ok) throw new Error(res.error || "AI triage failed");
      window.location.reload();
    } catch (e) {
      box.insertAdjacentHTML("beforeend", `<p class="flash flash-error">${esc(e.message)}</p>`);
      btn.disabled = false;
      btn.textContent = label;
    }
  }));

  async function generateFix(fid, btn) {
    const out = document.querySelector("[data-fix-out]");
    out.innerHTML = `<p class="notice">Generating a patch, applying it to a disposable copy, then syntax-checking and re-running every scanner on it. With a local AI model this can take a few minutes.</p>`;
    if (btn) btn.disabled = true;
    try {
      const res = await runTask(`/api/findings/${fid}/fix`, { mode: "auto" }, (t) => {
        const p = out.querySelector(".notice");
        if (p) p.dataset.elapsed = t.elapsed;
        if (btn) btn.textContent = `Working… ${Math.round(t.elapsed)}s`;
      });
      if (!res.ok) {
        out.innerHTML = `<p class="flash flash-error">${esc(res.error)}</p>`;
        if (btn) { btn.disabled = false; btn.textContent = "Generate & validate a fix"; }
        return;
      }
      window.location.hash = "solution";
      window.location.reload();
    } catch (e) {
      out.innerHTML = `<p class="flash flash-error">${esc(e.message)}</p>`;
      if (btn) { btn.disabled = false; btn.textContent = "Generate & validate a fix"; }
    }
  }
  document.querySelectorAll("[data-fix]").forEach((btn) => btn.addEventListener("click", () => generateFix(btn.dataset.fix, btn)));

  document.querySelectorAll("[data-status]").forEach((btn) => btn.addEventListener("click", async () => {
    try {
      await api(`/api/findings/${btn.dataset.finding}/status`, { method: "POST", body: { status: btn.dataset.status } });
      window.location.reload();
    } catch (e) { alert(e.message); }
  }));

  // the assistant's "Generate a fix" action links here with data-autofix
  document.addEventListener("click", (ev) => {
    const a = ev.target.closest("[data-autofix]");
    if (!a) return;
    const here = document.querySelector(`[data-fix="${a.dataset.autofix}"]`);
    if (here) { ev.preventDefault(); here.scrollIntoView({ behavior: "smooth", block: "center" }); generateFix(a.dataset.autofix, here); }
  });
})();
