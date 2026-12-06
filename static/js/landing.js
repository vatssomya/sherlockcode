(function () {
  "use strict";
  const form = document.querySelector("[data-submit-form]");
  if (!form) return;
  const source = form.querySelector("[data-source]");
  const tabs = form.querySelectorAll("[data-tab]");
  const panels = form.querySelectorAll("[data-panel]");
  const url = form.querySelector("#url");

  function select(name) {
    source.value = name;
    tabs.forEach((t) => t.setAttribute("aria-selected", String(t.dataset.tab === name)));
    panels.forEach((p) => { p.hidden = p.dataset.panel !== name; });
    url.required = name === "github";
  }
  tabs.forEach((t) => t.addEventListener("click", () => select(t.dataset.tab)));
  select("github");

  form.querySelectorAll("[data-dropzone]").forEach((zone) => {
    const input = zone.querySelector("[data-file-input]");
    const label = zone.querySelector("[data-file-name]");
    const show = () => { if (input.files.length) label.textContent = `${input.files[0].name} (${(input.files[0].size / 1048576).toFixed(1)} MB)`; };
    input.addEventListener("change", show);
    ["dragenter", "dragover"].forEach((e) => zone.addEventListener(e, (ev) => { ev.preventDefault(); zone.classList.add("drag"); }));
    ["dragleave", "drop"].forEach((e) => zone.addEventListener(e, (ev) => { ev.preventDefault(); zone.classList.remove("drag"); }));
    zone.addEventListener("drop", (ev) => { if (ev.dataTransfer.files.length) { input.files = ev.dataTransfer.files; show(); } });
  });

  form.addEventListener("submit", (ev) => {
    const kind = source.value;
    if ((kind === "zip" || kind === "file")) {
      const input = form.querySelector(`[data-panel="${kind}"] [data-file-input]`);
      if (!input.files.length) { ev.preventDefault(); input.closest("[data-dropzone]").focus(); alert("Choose a file to upload first."); return; }
    }
    const btn = form.querySelector("[data-start]");
    btn.disabled = true;
    btn.textContent = kind === "github" ? "Fetching repository…" : "Opening the case…";
  });
})();
