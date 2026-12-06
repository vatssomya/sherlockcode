"""JSON API (used by the pages' JavaScript and by scripts)."""
from __future__ import annotations

from flask import Blueprint, Response, abort, jsonify, request

from app import __version__, db
from app.chat.chat import chat_turn
from app.context.retrieval import fts_search
from app.ingest.github import IngestError
from app.ingest.workspace import read_text, src_dir
from app.jobs import tasks
from app.jobs.runner import get_job
from app.llm.registry import get_provider, reset_cache
from app.remediation.fixgen import generate_fix, patch_detail
from app.scanners.registry import scanner_status
from app.triage.triage import triage_finding
from app.understanding.facts import file_facts
from app.understanding.flows import route_trail
from app.understanding.graph import build_graph
from app.understanding.summaries import (explain_file, explain_project,
                                         generate_repository_understanding, get_file_summary)
from app.web.common import finding_or_404, get_project, project_index_ready, start_investigation
from app.web.filters import render_md

bp = Blueprint("api", __name__)


@bp.errorhandler(IngestError)
def _ingest_error(e):
    return jsonify({"error": str(e)}), 400


@bp.get("/health")
def health():
    ok, note = get_provider().available()
    return jsonify({"status": "ok", "version": __version__, "db": bool(db.scalar("SELECT 1")),
                    "llm": {"available": ok, "note": note}, "scanners": scanner_status()})


@bp.get("/llm/status")
def llm_status():
    reset_cache()
    ok, note = get_provider().available()
    return jsonify({"available": ok, "note": note})


@bp.post("/cases")
def create_case():
    src = request.form.get("source") or (request.get_json(silent=True) or {}).get("source", "")
    url = request.form.get("url") or (request.get_json(silent=True) or {}).get("url")
    pid, jid = start_investigation(src, url=url, upload=request.files.get("file"))
    return jsonify({"project_id": pid, "job_id": jid}), 201


@bp.get("/jobs/<int:job_id>")
def job_status(job_id: int):
    job = get_job(job_id)
    if not job:
        abort(404)
    job["index_ready"] = project_index_ready(job["project_id"])
    return jsonify(job)


@bp.get("/cases/<int:pid>/findings")
def findings(pid: int):
    get_project(pid)
    q = "SELECT id, title, category, cwe, severity, base_severity, confidence, file, line_start, status, ai_status, " \
        "ai_verdict, priority, fix_status FROM findings WHERE project_id=?"
    args = [pid]
    for key in ("severity", "category", "status"):
        if request.args.get(key):
            q += f" AND {key}=?"
            args.append(request.args[key])
    return jsonify([dict(r) for r in db.query(q + " ORDER BY priority DESC", args)])


@bp.post("/findings/<int:fid>/triage")
def triage(fid: int):
    finding_or_404(fid)
    return jsonify({"task": tasks.start("triage", triage_finding, fid, True)})


@bp.post("/findings/<int:fid>/status")
def set_status(fid: int):
    finding_or_404(fid)
    status = (request.get_json(silent=True) or {}).get("status")
    if status not in ("open", "false_positive", "accepted_risk", "resolved"):
        return jsonify({"error": "invalid status"}), 400
    db.update("findings", fid, {"status": status})
    return jsonify({"ok": True, "status": status})


@bp.post("/findings/<int:fid>/fix")
def fix(fid: int):
    finding_or_404(fid)
    mode = (request.get_json(silent=True) or {}).get("mode", "auto")
    if mode not in ("auto", "ai", "rule"):
        mode = "auto"
    return jsonify({"task": tasks.start("fix", generate_fix, fid, mode)})


@bp.get("/patches/<int:patch_id>")
def patch(patch_id: int):
    p = patch_detail(patch_id)
    if not p:
        abort(404)
    get_project(p["project_id"])
    return jsonify(p)


@bp.get("/patches/<int:patch_id>/diff")
def patch_diff(patch_id: int):
    p = patch_detail(patch_id)
    if not p:
        abort(404)
    get_project(p["project_id"])
    return Response(p["diff"] or "", mimetype="text/x-diff",
                    headers={"Content-Disposition": f"attachment; filename=sherlock-fix-{patch_id}.patch"})


@bp.get("/cases/<int:pid>/file")
def file_view(pid: int):
    get_project(pid)
    path = request.args.get("path", "")
    row = db.one("SELECT * FROM files WHERE project_id=? AND path=?", (pid, path))
    if not row:
        abort(404)
    content = None
    if row["analyzed"]:
        try:
            content = read_text(src_dir(pid), path)
        except (OSError, ValueError):
            content = None
    facts = file_facts(pid, path) if row["analyzed"] else {}
    if facts:
        facts.pop("file", None)
    return jsonify({"file": dict(row), "content": content, "facts": facts,
                    "summary": get_file_summary(pid, path) if row["analyzed"] else None})


@bp.post("/cases/<int:pid>/explain")
def explain(pid: int):
    get_project(pid)
    body = request.get_json(silent=True) or {}
    if body.get("target") == "project":
        return jsonify({"task": tasks.start("explain", explain_project, pid, bool(body.get("force")),
                                            unique_key=f"summary:{pid}:project")})
    path = body.get("path", "")
    return jsonify({"task": tasks.start("explain", explain_file, pid, path, bool(body.get("force")),
                                        unique_key=f"summary:{pid}:{path}")})


@bp.post("/cases/<int:pid>/understanding")
def understanding(pid: int):
    get_project(pid)
    if not project_index_ready(pid):
        return jsonify({"error": "Repository indexing is not complete yet. Try again when indexing finishes."}), 409
    task_id = tasks.start("understanding", generate_repository_understanding, pid,
                          unique_key=f"repository-understanding:{pid}", report_progress=True)
    return jsonify({"task": task_id}), 202


@bp.get("/cases/<int:pid>/graph")
def graph(pid: int):
    get_project(pid)
    return jsonify(build_graph(pid))


@bp.get("/cases/<int:pid>/trail/<int:rid>")
def trail(pid: int, rid: int):
    get_project(pid)
    t = route_trail(pid, rid)
    if not t:
        abort(404)
    return jsonify(t)


@bp.get("/cases/<int:pid>/search")
def search(pid: int):
    get_project(pid)
    return jsonify(fts_search(pid, request.args.get("q", ""), 25))


def _chat_task(pid, session_id, question, page):
    res = chat_turn(pid, session_id, question, page)
    res["html"] = str(render_md(res["markdown"], pid))
    return res


@bp.post("/cases/<int:pid>/chat")
def chat(pid: int):
    get_project(pid)
    if not project_index_ready(pid):
        return jsonify({"error": "Repository indexing is not complete yet. The Assistant will be available when indexing finishes."}), 409
    body = request.get_json(silent=True) or {}
    q = (body.get("question") or "").strip()
    if not q:
        return jsonify({"error": "Ask a question first."}), 400
    page = body.get("page") or {}
    page = {k: page.get(k) for k in ("finding_id", "file", "route_id", "view") if page.get(k)}
    if page.get("finding_id"):
        try:
            page["finding_id"] = int(page["finding_id"])
        except (TypeError, ValueError):
            page.pop("finding_id")
    return jsonify({"task": tasks.start("chat", _chat_task, pid, body.get("session_id"), q[:2000], page)})


@bp.post("/cases/<int:pid>/readiness")
def readiness(pid: int):
    get_project(pid)
    from app.readiness.assess import assess_project
    a = assess_project(pid)
    return jsonify({"overall": a["overall"], "label": a["label"]})


@bp.post("/cases/<int:pid>/reports")
def reports(pid: int):
    get_project(pid)
    from app.reports.report import generate
    return jsonify(generate(pid))


@bp.get("/tasks/<tid>")
def task(tid: str):
    t = tasks.get(tid)
    if not t:
        return jsonify({"error": "Task not found (the server may have restarted). Try again."}), 404
    return jsonify(t)
