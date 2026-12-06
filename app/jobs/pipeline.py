"""The one-time investigation pipeline.

Fetching → Inventory → Parsing → Indexing → Scanning → Correlating →
AI Triage → Understanding → Readiness Assessment → Complete

Every stage records real status in analysis_jobs. A failure in an optional
stage (AI, an external scanner) never discards deterministic results.
"""
from __future__ import annotations

import time
from pathlib import Path

from app import db
from app.findings.normalize import correlate, persist, run_scanners
from app.indexer.indexer import index_project
from app.ingest import workspace as ws
from app.ingest.github import IngestError
from app.inventory.inventory import build_inventory
from app.jobs.runner import now, set_stage, update_job
from app.scanners.base import ScanContext
from app.scanners.registry import all_scanners


def run_analysis(job_id: int, project_id: int, source_type: str, url: str | None = None,
                 upload_path: str | None = None, filename: str | None = None) -> None:
    update_job(job_id, status="running", started_at=now())
    db.update("projects", project_id, {"status": "running"})
    t0 = time.time()
    partial = False

    # ---- Fetching ----------------------------------------------------------------
    set_stage(job_id, "fetching", "running")
    try:
        meta = ws.prepare(project_id, source_type, url=url,
                          upload_path=Path(upload_path) if upload_path else None, filename=filename)
    except IngestError as exc:
        _fail(job_id, project_id, "fetching", str(exc))
        return
    finally:
        if upload_path:
            Path(upload_path).unlink(missing_ok=True)
    src = ws.src_dir(project_id)
    db.update("projects", project_id, {
        "workspace_path": str(src), "commit_sha": meta.get("commit"), "license": meta.get("license"),
    })
    set_stage(job_id, "fetching", "done", meta.get("method") or source_type)

    # ---- Inventory ---------------------------------------------------------------
    set_stage(job_id, "inventory", "running")
    walked = ws.walk(src)
    coverage = walked.coverage()
    if coverage["analyzed"] == 0:
        _fail(job_id, project_id, "inventory", "No analysable files were found in this project "
              "(everything was binary, generated, oversized or an unsupported type).")
        return
    project = db.one("SELECT name FROM projects WHERE id=?", (project_id,))
    inventory, profile, deps, roles = build_inventory(src, walked, project["name"])
    db.update("projects", project_id, {"inventory_json": db.dumps(inventory), "profile_json": db.dumps(profile)})
    update_job(job_id, coverage_json=coverage)
    langs = ", ".join(l["language"] for l in inventory["languages"]["value"][:4])
    set_stage(job_id, "inventory", "done", f"{coverage['analyzed']} of {coverage['discovered']} files · {langs}")

    # ---- Parsing + Indexing ------------------------------------------------------------
    set_stage(job_id, "parsing", "running")

    def on_progress(event, info):
        if event == "parsed":
            n_err = len(info["parse_errors"])
            set_stage(job_id, "parsing", "partial" if n_err else "done",
                      f"{info['parsed']} source files parsed" + (f", {n_err} with syntax errors" if n_err else ""))
            set_stage(job_id, "indexing", "running")

    summary = index_project(project_id, src, walked.files, roles, deps, progress=on_progress)
    coverage["parse_errors"] = summary["parse_errors"]
    update_job(job_id, coverage_json=coverage)
    set_stage(job_id, "indexing", "done",
              f"{summary['symbols']} symbols · {summary['routes']} routes · {summary['chunks']} searchable chunks")
    _enrich_inventory(project_id, inventory)

    # ---- Scanning --------------------------------------------------------------------
    set_stage(job_id, "scanning", "running")
    ctx = ScanContext(project_id, src)
    raws, tool_status = run_scanners(ctx, all_scanners())
    failed = [k for k, v in tool_status.items() if v["status"] == "failed"]
    ran = [v["label"] for v in tool_status.values() if v["status"] == "ok"]
    partial = partial or bool(failed)
    set_stage(job_id, "scanning", "partial" if failed else "done",
              f"{len(raws)} raw results from {len(ran)} scanners" + (f" · failed: {', '.join(failed)}" if failed else ""))

    # ---- Correlating -----------------------------------------------------------------
    set_stage(job_id, "correlating", "running")
    merged = correlate(raws)
    n = persist(project_id, ctx, merged)
    _enrich_inventory(project_id, inventory, after_scan=True)
    set_stage(job_id, "correlating", "done", f"{len(raws)} results → {n} findings after de-duplication")

    # ---- AI Triage -------------------------------------------------------------------------
    from app.llm.registry import get_provider
    provider = get_provider()
    llm_ok, llm_note = provider.available()
    update_job(job_id, tools_json={"scanners": tool_status, "llm": {
        "available": llm_ok, "note": llm_note, "provider": provider.name, "model": provider.model}})
    set_stage(job_id, "ai_triage", "running")
    if llm_ok:
        from app.triage.triage import triage_project
        res = triage_project(project_id)
        detail = (f"{res['done']} findings triaged by {provider.model}"
                  + (f", {res['failed']} failed" if res["failed"] else "")
                  + (f", {res['remaining']} awaiting on-demand review" if res["remaining"] else ""))
        set_stage(job_id, "ai_triage", "done" if not res["failed"] else "partial", detail)
    else:
        db.execute("UPDATE findings SET ai_status='unavailable' WHERE project_id=?", (project_id,))
        set_stage(job_id, "ai_triage", "skipped", f"AI unavailable ({llm_note}). Deterministic findings kept.")

    # ---- Understanding -----------------------------------------------------------------------
    set_stage(job_id, "understanding", "skipped",
              "Optional repository summaries are deferred. Generate them from the Assistant when needed.")

    # ---- Readiness ------------------------------------------------------------------------
    set_stage(job_id, "readiness", "running")
    from app.readiness.assess import assess_project
    try:
        a = assess_project(project_id)
        set_stage(job_id, "readiness", "done", f"Estimated readiness {a['overall']:.0f}% · {a['label']}")
    except Exception as exc:
        partial = True
        set_stage(job_id, "readiness", "failed", f"{type(exc).__name__}: {exc}"[:200])

    set_stage(job_id, "complete", "done", f"Finished in {time.time() - t0:.1f}s")
    final = "partial" if partial else "complete"
    update_job(job_id, status=final, finished_at=now())
    db.update("projects", project_id, {"status": final})


def _fail(job_id: int, project_id: int, stage: str, message: str) -> None:
    set_stage(job_id, stage, "failed", message)
    update_job(job_id, status="failed", error=message, finished_at=now())
    db.update("projects", project_id, {"status": "failed"})


def _enrich_inventory(project_id: int, inventory: dict, after_scan: bool = False) -> None:
    routes = db.query("SELECT method, path, file FROM routes WHERE project_id=?", (project_id,))
    inventory["routes"] = {
        "status": "detected" if routes else "not_detected",
        "value": len(routes), "evidence": sorted({r["file"] for r in routes})[:12],
        "note": None if routes else "No HTTP routes found in supported frameworks (Flask, FastAPI, Django urls, Express).",
    }
    inventory["api_endpoints"] = {
        "status": "detected" if routes else "not_detected",
        "value": [f"{r['method']} {r['path']}" for r in routes[:40]], "evidence": [], "note": None,
    }
    if after_scan:
        sec = db.query("SELECT file, line_start FROM findings WHERE project_id=? AND category='secrets'", (project_id,))
        inventory["secret_candidates"] = {
            "status": "detected" if sec else "not_detected", "value": len(sec),
            "evidence": [f"{r['file']}:{r['line_start']}" for r in sec][:12], "note": None,
        }
    db.update("projects", project_id, {"inventory_json": db.dumps(inventory)})
