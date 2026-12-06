"""Fix validation.

Steps (all on the disposable copy created when the patch was applied):
  1. Patch application  — exact, single-match blocks only
  2. Syntax check       — Python compile() and `node --check` (parse only,
                          nothing is executed)
  3. Targeted re-scan   — the full deterministic pipeline (index + every
                          scanner) runs on the patched copy as a temporary
                          shadow project; is the original issue still there?
  4. Regression scan    — new findings in the changed files?
  5. LLM review         — does the change address the root cause? (optional)
Statuses: Fixed — Verified · Fixed — AI Reviewed Only · Partially Fixed ·
Not Fixed · Regression Introduced · Patch Failed · Validation Failed ·
Needs Manual Review. Validation never claims the application is secure.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
from pathlib import Path

from app import db
from app.findings.normalize import correlate, persist, run_scanners
from app.indexer.indexer import index_project
from app.ingest import workspace as ws
from app.inventory.inventory import build_inventory
from app.llm.guard import DataBlock, PromptBuilder
from app.llm.registry import get_provider
from app.llm.schemas import ReviewOut
from app.llm.service import run_task
from app.scanners.base import ScanContext
from app.scanners.registry import all_scanners

FIXED_VERIFIED = "Fixed — Verified"
FIXED_AI = "Fixed — AI Reviewed Only"
PARTIAL = "Partially Fixed"
NOT_FIXED = "Not Fixed"
REGRESSION = "Regression Introduced"
PATCH_FAILED = "Patch Failed"
VALIDATION_FAILED = "Validation Failed"
MANUAL = "Needs Manual Review"
JUDGEMENT_CATEGORIES = {"access_control"}     # deterministic checks are weak evidence here
LINE_TOLERANCE = 15


def syntax_check(workdir: Path, changed: list[str]) -> tuple[bool, list[str]]:
    msgs, ok = [], True
    node = shutil.which("node")
    for rel in changed:
        path = workdir / rel
        text = path.read_text(encoding="utf-8", errors="replace")
        if rel.endswith(".py"):
            try:
                compile(text, rel, "exec", dont_inherit=True)   # parses only; nothing is executed
                msgs.append(f"{rel}: Python syntax OK")
            except SyntaxError as exc:
                ok = False
                msgs.append(f"{rel}: SyntaxError line {exc.lineno}: {exc.msg}")
        elif rel.endswith((".js", ".mjs", ".cjs")):
            if node:
                try:
                    p = subprocess.run([node, "--check", str(path)], capture_output=True, text=True, timeout=30)
                    if p.returncode == 0:
                        msgs.append(f"{rel}: JavaScript syntax OK (node --check)")
                    else:
                        ok = False
                        msgs.append(f"{rel}: {(p.stderr or 'syntax error').strip().splitlines()[-1][:200]}")
                except subprocess.TimeoutExpired:
                    msgs.append(f"{rel}: syntax check timed out (skipped)")
            else:
                msgs.append(f"{rel}: Node.js not installed — JavaScript syntax not checked")
        elif rel.endswith(".json"):
            try:
                json.loads(text)
                msgs.append(f"{rel}: JSON OK")
            except ValueError as exc:
                ok = False
                msgs.append(f"{rel}: invalid JSON ({exc})")
        else:
            msgs.append(f"{rel}: no syntax checker for this file type")
    return ok, msgs


def analyse_directory(root: Path, name: str) -> int:
    """Run the deterministic pipeline on a directory as a temporary project."""
    pid = db.insert("projects", {"name": name, "source_type": "shadow", "status": "shadow",
                                 "workspace_path": str(root)})
    walked = ws.walk(root)
    inventory, profile, deps, roles = build_inventory(root, walked, name)
    db.update("projects", pid, {"inventory_json": db.dumps(inventory), "profile_json": db.dumps(profile)})
    index_project(pid, root, walked.files, roles, deps)
    ctx = ScanContext(pid, root)
    raws, _ = run_scanners(ctx, all_scanners())
    persist(pid, ctx, correlate(raws))
    return pid


def _route_key(route_id) -> tuple | None:
    if not route_id:
        return None
    r = db.one("SELECT method, path FROM routes WHERE id=?", (route_id,))
    return (r["method"], r["path"]) if r else None


def _matches(orig: dict, cand: dict) -> bool:
    if cand["category"] != orig["category"] or cand["file"] != orig["file"]:
        return False
    o_rel, c_rel = db.loads(orig["related_json"], {}) or {}, db.loads(cand["related_json"], {}) or {}
    if orig["category"] in ("access_control", "rate_limiting") and o_rel.get("route"):
        return _route_key(o_rel.get("route")) == _route_key(c_rel.get("route")) and \
            set(db.loads(orig["rule_ids"], [])) & set(db.loads(cand["rule_ids"], []))
    if orig["category"] == "vulnerable_dependency":
        return orig["title"] == cand["title"]
    same_rule = set(db.loads(orig["rule_ids"], [])) & set(db.loads(cand["rule_ids"], []))
    return bool(same_rule) and abs((cand["line_start"] or 0) - (orig["line_start"] or 0)) <= LINE_TOLERANCE


def _line_key(project_id: int, root: Path, f: dict) -> tuple:
    try:
        text = ws.read_text(root, f["file"]).splitlines()[f["line_start"] - 1].strip()
    except (OSError, ValueError, IndexError, TypeError):
        text = ""
    return (f["category"], tuple(sorted(db.loads(f["rule_ids"], []))), re.sub(r"\s+", " ", text))


def validate_patch(patch_id: int) -> dict:
    t0 = time.time()
    patch = db.row_dict(db.one("SELECT * FROM patches WHERE id=?", (patch_id,)), ["blocks_json"])
    finding = db.row_dict(db.one("SELECT * FROM findings WHERE id=?", (patch["finding_id"],)))
    pid = finding["project_id"]
    steps = []

    def step(name, status, detail):
        steps.append({"name": name, "status": status, "detail": detail})

    def done(status):
        db.update("findings", finding["id"], {"fix_status": status, "validation_status": status})
        vid = db.insert("validation_results", {"patch_id": patch_id, "status": status, "steps_json": db.dumps(steps),
                                               "duration_ms": int((time.time() - t0) * 1000)})
        return {"id": vid, "status": status, "steps": steps}

    # 1. apply
    if patch["apply_status"] != "applied":
        step("Apply patch to disposable copy", "fail", patch["apply_error"] or "patch could not be applied")
        return done(PATCH_FAILED)
    workdir = ws.project_dir(pid) / "patches" / f"patch-{patch_id}" / "src"
    if not workdir.is_dir():
        step("Apply patch to disposable copy", "fail", "disposable copy is missing — regenerate the patch")
        return done(VALIDATION_FAILED)
    changed = sorted({re.sub(r"^b/", "", m) for m in re.findall(r"^\+\+\+ (\S+)", patch["diff"] or "", re.M)})
    step("Apply patch to disposable copy", "pass", f"{len(changed)} file(s) changed: {', '.join(changed)}. "
                                                   f"The original project was not modified.")
    # 2. syntax
    ok, msgs = syntax_check(workdir, changed)
    step("Syntax check (parse only)", "pass" if ok else "fail", "; ".join(msgs))
    if not ok:
        return done(VALIDATION_FAILED)
    # 3 + 4. re-scan the patched copy
    shadow = analyse_directory(workdir, f"shadow-of-{pid}-patch-{patch_id}")
    try:
        orig_all = [dict(r) for r in db.query("SELECT * FROM findings WHERE project_id=? AND file IN (%s)" %
                                              ",".join("?" * len(changed)), (pid, *changed))] if changed else []
        new_all = [dict(r) for r in db.query("SELECT * FROM findings WHERE project_id=? AND file IN (%s)" %
                                             ",".join("?" * len(changed)), (shadow, *changed))] if changed else []
        if finding["file"] not in changed:
            new_all += [dict(r) for r in db.query("SELECT * FROM findings WHERE project_id=? AND file=?",
                                                  (shadow, finding["file"]))]
        src_root = ws.src_dir(pid)
        target_key = _line_key(pid, src_root, finding)
        other_keys = {_line_key(pid, src_root, f) for f in orig_all if f["id"] != finding["id"]}

        def is_still(c):
            if not _matches(finding, c):
                return False
            if finding["category"] in ("access_control", "rate_limiting", "vulnerable_dependency"):
                return True
            ck = _line_key(shadow, workdir, c)
            # an untouched neighbouring issue of the same kind is a different finding
            return ck == target_key or ck not in other_keys
        still = [c for c in new_all if is_still(c)]
        same_before = [f for f in orig_all if f["category"] == finding["category"] and f["file"] == finding["file"]]
        same_after = [f for f in new_all if f["category"] == finding["category"] and f["file"] == finding["file"]]
        if still:
            step("Targeted re-scan", "fail", f"The original issue is still detected at "
                 f"{still[0]['file']}:{still[0]['line_start']} ({still[0]['title']}).")
        else:
            step("Targeted re-scan", "pass", f"The {finding['category']} evidence at {finding['file']}:"
                                             f"{finding['line_start']} is no longer detected by any scanner.")
        src = ws.src_dir(pid)
        orig_keys = {_line_key(pid, src, f) for f in orig_all}
        still_ids = {c["id"] for c in still}
        from collections import Counter

        def kind(f):
            return (f["category"], f["file"], f["title"])
        before_kinds = Counter(kind(f) for f in orig_all)
        regressions, seen_kinds = [], Counter()
        for c in new_all:
            if c["id"] in still_ids or _line_key(shadow, workdir, c) in orig_keys:
                continue
            seen_kinds[kind(c)] += 1
            if seen_kinds[kind(c)] > before_kinds.get(kind(c), 0) - (1 if kind(c) == kind(finding) else 0):
                regressions.append(c)
        if regressions:
            step("Regression scan", "fail", "New findings in changed files: " + "; ".join(
                f"[{r['severity']}] {r['title']} ({r['file']}:{r['line_start']})" for r in regressions[:5]))
        else:
            step("Regression scan", "pass", "No new findings in the changed files.")
    finally:
        db.execute("DELETE FROM projects WHERE id=?", (shadow,))
    # 5. LLM review
    review = None
    if get_provider().available()[0]:
        pb = PromptBuilder()
        msgs = pb.messages(
            "Review this patch for the finding. Does it address the root cause? Does it introduce a new problem "
            "or change behaviour beyond the fix? Return JSON.",
            [DataBlock("finding", f"{finding['title']} ({finding['category']}, {finding['cwe']}) at "
                                  f"{finding['file']}:{finding['line_start']}\n{finding['message']}"),
             DataBlock("code", patch["diff"][:8000], None, None)],
            "Be strict: a fix that only hides the symptom does not address the root cause.")
        res = run_task("review", msgs, schema=ReviewOut, project_id=pid, max_tokens=500)
        if res.ok:
            review = res.data
            agree = review.addresses_root_cause and not review.introduces_new_issue
            step("LLM review", "pass" if agree else "warn",
                 f"{'Agrees' if agree else 'Disagrees'}: root cause addressed = {review.addresses_root_cause}, "
                 f"new issue = {review.introduces_new_issue}, behaviour change = {review.behaviour_change}. "
                 f"{review.comments}")
        else:
            step("LLM review", "skip", f"LLM review failed: {res.error}")
    else:
        step("LLM review", "skip", "No local model available — deterministic checks only.")
    # verdict
    if still:
        return done(PARTIAL if len(same_after) < len(same_before) else NOT_FIXED)
    if any(s["name"] == "Regression scan" and s["status"] == "fail" for s in steps):
        return done(REGRESSION)
    review_agrees = review is not None and review.addresses_root_cause and not review.introduces_new_issue
    if finding["category"] in JUDGEMENT_CATEGORIES or finding["is_candidate"]:
        return done(FIXED_AI if review_agrees else MANUAL)
    if review is not None and not review_agrees:
        return done(MANUAL)
    return done(FIXED_VERIFIED)
