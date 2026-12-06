"""Fix generation — the second agentic loop.

generate (AI search/replace blocks, or a rule-based recipe)
  → apply to a disposable copy → validate
  → if not fixed: regenerate ONCE with the validator's feedback → validate
The original project is never modified; the user downloads the diff.
"""
from __future__ import annotations

from app import config, db
from app.context.retrieval import Pack, file_lines, finding_blocks
from app.findings.taxonomy import CATEGORIES
from app.llm.guard import DataBlock, PromptBuilder
from app.llm.registry import get_provider
from app.llm.schemas import FixOut
from app.llm.service import run_task
from app.remediation.patcher import apply_blocks
from app.remediation.recipes import recipe_for
from app.validation import validate as V

RETRYABLE = {V.PATCH_FAILED, V.VALIDATION_FAILED, V.NOT_FIXED, V.REGRESSION, V.PARTIAL}
GOOD = {V.FIXED_VERIFIED, V.FIXED_AI}

FIX_RULES = """Produce the smallest correct patch for the finding.
- Output JSON: {"explanation": ..., "blocks": [{"file": ..., "find": ..., "replace": ...}], "notes": ...}
- `find` must be copied EXACTLY from the code shown (same indentation), WITHOUT the "  12| " line-number \
prefix, and must occur only once in the file. Use 1-8 lines per block.
- `replace` is the new code for exactly that text. Keep the surrounding style.
- Fix the root cause (e.g. bound SQL parameters, ownership check, env-based secret), not the symptom.
- Do not touch unrelated code. Avoid new dependencies; if one is unavoidable, say so in notes.
- If you add an import, use a separate block that replaces an existing import line with itself plus the new import."""


def _create_patch(finding: dict, blocks: list[dict], origin: str, explanation: str, attempt: int) -> dict:
    pid = db.insert("patches", {"project_id": finding["project_id"], "finding_id": finding["id"], "origin": origin,
                                "attempt": attempt, "explanation": explanation, "blocks_json": db.dumps(blocks)})
    res = apply_blocks(finding["project_id"], blocks, f"patch-{pid}")
    db.update("patches", pid, {"diff": res.diff, "apply_status": "applied" if res.ok else "failed",
                               "apply_error": res.error})
    return {"patch_id": pid, "applied": res.ok, "error": res.error}


def _ai_blocks(finding: dict, feedback: str | None) -> tuple[list[dict], str] | tuple[None, str]:
    pack = Pack(budget=config.settings.context_budget_chars)
    finding_blocks(finding["project_id"], finding, pack)
    loc = db.scalar("SELECT loc FROM files WHERE project_id=? AND path=?", (finding["project_id"], finding["file"])) or 0
    if loc <= 300:
        pack.add(DataBlock("code", file_lines(finding["project_id"], finding["file"], 1, loc), finding["file"],
                           f"1-{loc}"), required=True)
    ai = db.loads(finding.get("ai_json"), {}) or {}
    cat = CATEGORIES.get(finding["category"], {})
    task = (f"Write a patch that fixes finding #{finding['id']} ({cat.get('name')}) in {finding['file']} around "
            f"line {finding['line_start']}. Recommended approach: {ai.get('remediation') or cat.get('hint')}")
    if feedback:
        task += f"\n\nYour previous patch did not pass validation. Validator feedback:\n{feedback}\nFix that."
    msgs = PromptBuilder().messages(task, pack.blocks, FIX_RULES)
    res = run_task("fix", msgs, schema=FixOut, project_id=finding["project_id"], max_tokens=1500,
                   use_cache=feedback is None)
    if not res.ok:
        return None, res.error or "model error"
    out: FixOut = res.data
    blocks = [b.model_dump() for b in out.blocks]
    return blocks, out.explanation + (f"\n\nNotes: {out.notes}" if out.notes else "")


def generate_fix(finding_id: int, mode: str = "auto") -> dict:
    finding = db.row_dict(db.one("SELECT * FROM findings WHERE id=?", (finding_id,)))
    if not finding:
        return {"ok": False, "error": "Finding not found."}
    attempts = []
    llm_ok = get_provider().available()[0]
    best = None

    def record(patch: dict, origin: str, explanation: str) -> dict:
        v = V.validate_patch(patch["patch_id"])   # a failed apply is recorded as "Patch Failed"
        entry = {"patch_id": patch["patch_id"], "origin": origin, "status": v["status"], "steps": v["steps"],
                 "explanation": explanation}
        attempts.append(entry)
        return entry

    if mode in ("auto", "ai") and llm_ok and finding["category"] not in ("prompt_injection",):
        feedback = None
        for attempt in (1, 2):
            blocks, explanation = _ai_blocks(finding, feedback)
            if blocks is None:
                attempts.append({"patch_id": None, "origin": "ai", "status": "AI unavailable",
                                 "steps": [], "explanation": explanation})
                break
            entry = record(_create_patch(finding, blocks, "ai", explanation, attempt), "ai", explanation)
            best = entry
            if entry["status"] not in RETRYABLE:
                break
            feedback = "\n".join(f"- {s['name']}: {s['status']} — {s['detail']}" for s in entry["steps"]
                                 if s["status"] in ("fail", "warn"))[:2000]
    if (best is None or best["status"] not in GOOD) and mode in ("auto", "rule"):
        recipe = recipe_for(finding)
        if recipe:
            blocks, explanation = recipe
            entry = record(_create_patch(finding, blocks, "rule", explanation, len(attempts) + 1), "rule", explanation)
            if best is None or entry["status"] in GOOD or best["status"] not in GOOD:
                best = entry
    if best is None:
        hint = CATEGORIES.get(finding["category"], {}).get("hint", "")
        why = "No local AI model is available" if not llm_ok else "The AI could not produce a patch"
        return {"ok": False, "error": f"{why}, and no rule-based fix exists for this exact code pattern. "
                                      f"Recommended remediation: {hint}", "attempts": attempts}
    return {"ok": True, "best": best, "attempts": attempts}


def patch_detail(patch_id: int) -> dict | None:
    p = db.row_dict(db.one("SELECT * FROM patches WHERE id=?", (patch_id,)), ["blocks_json"])
    if not p:
        return None
    v = db.row_dict(db.one("SELECT * FROM validation_results WHERE patch_id=? ORDER BY id DESC LIMIT 1", (patch_id,)),
                    ["steps_json"])
    p["validation"] = v
    return p
