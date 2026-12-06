(function () {
  "use strict";
  const panel = document.querySelector("[data-understanding]");
  if (!panel) return;
  const button = panel.querySelector("[data-generate-understanding]");
  const status = panel.querySelector("[data-understanding-status]");

  button.addEventListener("click", async () => {
    button.disabled = true;
    status.textContent = "Starting repository understanding…";
    try {
      const result = await Sherlock.runTask(`/api/cases/${panel.dataset.project}/understanding`, {}, (task) => {
        const progress = task.progress;
        status.textContent = progress ? progress.message : `Generating summaries… ${Math.round(task.elapsed)}s`;
      });
      if (result.failed && result.failed.length) {
        const first = result.failed[0];
        status.textContent = `Finished with ${result.failed.length} issue(s); ${result.completed} of ${result.total} summaries are available. ${first.target}: ${first.error}`;
      } else {
        status.textContent = `Repository understanding is ready. ${result.reused} cached summaries reused; ${result.generated} generated.`;
      }
      button.textContent = "Generate Again";
      button.disabled = false;
    } catch (error) {
      status.textContent = error.message;
      button.disabled = false;
    }
  });
})();
