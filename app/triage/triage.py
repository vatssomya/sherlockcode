"""AI triage of deterministic findings.

The model receives the finding, its evidence/trail and surrounding
repository context, and returns a structured verdict. Guarantees:
  * the deterministic fields (base severity, evidence, trail) never change;
  * the effective severity may move at most one level from the base;
  * "likely false positive" only *annotates* — the finding stays listed;
  * heuristic candidates (e.g. IDOR) never exceed medium confidence
    without a human decision.
"""
from __future__ import annotations

import time

from app import config, db
from app.context.retrieval import Pack, finding_blocks
from app.findings.normalize import priority
from app.findings.taxonomy import CATEGORIES, clamp_severity
from app.llm.guard import PromptBuilder
from app.llm.schemas import TriageOut
from app.llm.service import run_task

TASK_RULES = """Decide whether the finding is a real, exploitable problem in THIS repository.
- verdict: likely_true (evidence and context show a real issue), likely_false_positive \
(context clearly shows it is not exploitable, e.g. test-only code, constant input, \
non-security use), or uncertain.
- severity: critical (remote, unauthenticated compromise of data/accounts/server), high \
(serious, but needs a signed-in user or extra conditions), medium (limited impact or \
harder to exploit), low (defence-in-depth), info.
- Base your reasoning on the code shown. Cite locations as path:line.
- remediation: concrete steps for this code (what to change, and how).
Return JSON only."""


def _task_text(f: dict) -> str:
    cat = CATEGORIES.get(f["category"], {})
    return (f"Triage finding #{f['id']} ({cat.get('name', f['category'])}). The deterministic scanner rated it "
            f"{f['base_severity']}. Explain why it is or is not exploitable here, its impact, its root cause, "
            f"and how to fix it. Fill every JSON field.")


def triage_finding(finding_id: int, force: bool = False, context: str = "repository") -> dict:
    """context='repository' (default) packs trail, callers/callees and route facts;
    context='snippet' gives only the finding and ±6 lines (evaluation ablation)."""
    f = db.row_dict(db.one("SELECT * FROM findings WHERE id=?", (finding_id,)))
    if not f:
        return {"ok": False, "error": "finding not found"}
    pack = Pack(budget=config.settings.context_budget_chars)
    if context == "snippet":
        from app.context.retrieval import file_lines
        from app.llm.guard import DataBlock
        pack.add(DataBlock("finding", f"Finding #{f['id']}: {f['title']}\ncategory: {f['category']} ({f['cwe']})\n"
                                      f"deterministic severity: {f['base_severity']}\nscanner message: {f['message']}"),
                 required=True)
        if f["file"] and f["line_start"]:
            pack.add(DataBlock("code", file_lines(f["project_id"], f["file"], f["line_start"] - 6, f["line_start"] + 6),
                               f["file"]), required=True)
    else:
        finding_blocks(f["project_id"], f, pack)
    pb = PromptBuilder()
    msgs = pb.messages(_task_text(f), pack.blocks, TASK_RULES)
    res = run_task("triage", msgs, schema=TriageOut, project_id=f["project_id"], use_cache=not force,
                   max_tokens=900)
    if not res.ok:
        db.update("findings", finding_id, {"ai_status": "failed",
                                           "ai_json": db.dumps({"error": res.error})})
        return {"ok": False, "error": res.error}
    out: TriageOut = res.data
    effective = clamp_severity(f["base_severity"], out.severity)
    if out.verdict == "likely_false_positive":
        effective = f["base_severity"]           # annotate, never silently downgrade a FP verdict
    conf = f["confidence"]
    if out.verdict == "likely_true" and not f["is_candidate"]:
        conf = "high" if out.confidence in ("high", "medium") and conf != "low" else conf
    elif out.verdict == "likely_false_positive":
        conf = "low"
    rel = db.loads(f["related_json"], {}) or {}
    exp = 1.35 if "without authentication" in (rel.get("exposure") or "") or "browser" in (rel.get("exposure") or "") \
        else 1.15 if "signed-in" in (rel.get("exposure") or "") else 1.0
    pr = priority(effective, conf, exp, False) * (0.3 if out.verdict == "likely_false_positive" else 1.0)
    data = out.model_dump()
    data.update({"model": res.model, "cached": res.cached, "latency_ms": res.latency_ms,
                 "severity_note": (f"AI proposed {out.severity}; bounded to {effective} (max ±1 level from the "
                                   f"deterministic {f['base_severity']})") if out.severity != effective else ""})
    db.update("findings", finding_id, {
        "ai_status": "done", "ai_verdict": out.verdict, "ai_severity": out.severity, "ai_json": db.dumps(data),
        "severity": effective, "confidence": conf, "priority": round(pr, 3)})
    return {"ok": True, "verdict": out.verdict, "severity": effective}


def triage_project(project_id: int) -> dict:
    s = config.settings
    rows = db.query("SELECT id FROM findings WHERE project_id=? AND category NOT IN ('prompt_injection') "
                    "AND base_severity != 'info' ORDER BY priority DESC", (project_id,))
    done = failed = 0
    t0 = time.time()
    for i, r in enumerate(rows):
        if i >= s.triage_max_findings or time.time() - t0 > s.triage_time_budget_s:
            break
        res = triage_finding(r["id"])
        if res["ok"]:
            done += 1
        else:
            failed += 1
            if failed >= 3 and done == 0:   # model is not working — stop wasting time
                break
    remaining = db.scalar("SELECT COUNT(*) FROM findings WHERE project_id=? AND ai_status='pending'", (project_id,))
    return {"done": done, "failed": failed, "remaining": remaining}
