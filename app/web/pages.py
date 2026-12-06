"""HTML pages."""
from __future__ import annotations

import shutil
from collections import Counter

from flask import Blueprint, abort, flash, redirect, render_template, request, send_file, url_for

from app import db
from app.findings.taxonomy import CATEGORIES, SEVERITIES
from app.ingest.github import IngestError
from app.ingest.workspace import project_dir
from app.llm.registry import get_provider
from app.readiness.assess import latest_assessment
from app.reports.report import report_path
from app.scanners.registry import scanner_status
from app.understanding.facts import project_overview
from app.understanding.summaries import get_project_summary
from app.web.common import (finding_or_404, get_project, latest_job, project_index_ready,
                            start_investigation)

bp = Blueprint("pages", __name__)


def _counts(pid: int) -> dict:
    rows = db.query("SELECT severity, ai_status, ai_verdict FROM findings WHERE project_id=? AND status='open' "
                    "AND category!='prompt_injection'", (pid,))
    sev = Counter(r["severity"] for r in rows)
    return {"severity": {s: sev.get(s, 0) for s in SEVERITIES}, "total": len(rows),
            "ai_confirmed": sum(1 for r in rows if r["ai_verdict"] == "likely_true"),
            "ai_fp": sum(1 for r in rows if r["ai_verdict"] == "likely_false_positive"),
            "unreviewed": sum(1 for r in rows if r["ai_status"] != "done")}


def risk_level(sev: dict, routes_public_critical: bool = False) -> tuple[str, str]:
    if sev.get("critical"):
        return "Critical", "At least one critical finding is open."
    if sev.get("high"):
        return "High", "High-severity findings are open; no critical ones."
    if sev.get("medium"):
        return "Moderate", "Only medium or lower findings are open."
    if sev.get("low"):
        return "Low", "Only low-severity findings are open."
    return "No findings", "The scanners that ran reported nothing open. This does not prove the code is secure."


def _case_ctx(pid: int, active: str) -> dict:
    p = get_project(pid)
    return {"project": p, "active": active, "job": latest_job(pid), "counts": _counts(pid)}


@bp.route("/")
def index():
    cases = [dict(r) for r in db.query(
        "SELECT p.id, p.name, p.source_type, p.status, p.created_at, "
        "(SELECT COUNT(*) FROM findings f WHERE f.project_id=p.id AND f.status='open' AND f.category!='prompt_injection') n "
        "FROM projects p WHERE p.source_type!='shadow' ORDER BY p.id DESC LIMIT 8")]
    llm_ok, llm_note = get_provider().available()
    return render_template("index.html", cases=cases, llm_ok=llm_ok, llm_note=llm_note)


@bp.route("/investigate", methods=["POST"])
def investigate():
    source = request.form.get("source", "")
    try:
        pid, jid = start_investigation(source, url=request.form.get("url"),
                                       upload=request.files.get("zipfile" if source == "zip" else "codefile"))
    except IngestError as exc:
        flash(str(exc), "error")
        return redirect(url_for("pages.index"))
    return redirect(url_for("pages.progress", job_id=jid))


@bp.route("/jobs/<int:job_id>")
def progress(job_id: int):
    job = db.row_dict(db.one("SELECT * FROM analysis_jobs WHERE id=?", (job_id,)), ["stages_json"])
    if not job:
        abort(404, description="Investigation not found.")
    job["index_ready"] = project_index_ready(job["project_id"])
    return render_template("progress.html", job=job, project=get_project(job["project_id"]))


@bp.route("/cases")
def cases():
    rows = [dict(r) for r in db.query(
        "SELECT p.*, (SELECT COUNT(*) FROM findings f WHERE f.project_id=p.id AND f.status='open' "
        "AND f.category!='prompt_injection') n, (SELECT overall FROM readiness_assessments a WHERE a.project_id=p.id "
        "ORDER BY a.id DESC LIMIT 1) readiness FROM projects p WHERE p.source_type!='shadow' ORDER BY p.id DESC")]
    return render_template("cases.html", cases=rows)


@bp.route("/cases/<int:pid>")
def case(pid: int):
    ctx = _case_ctx(pid, "case")
    job = ctx["job"]
    if job and job["status"] in ("queued", "running"):
        return redirect(url_for("pages.progress", job_id=job["id"]))
    ov = project_overview(pid)
    top = [db.row_dict(r) for r in db.query(
        "SELECT * FROM findings WHERE project_id=? AND status='open' AND category!='prompt_injection' "
        "ORDER BY priority DESC LIMIT 5", (pid,))]
    routes = db.query("SELECT auth, authz, rate_limit FROM routes WHERE project_id=?", (pid,))
    surface = {"total": len(routes), "public": sum(r["auth"] == "public" for r in routes),
               "idor": sum(r["authz"] == "missing" for r in routes),
               "no_limit": sum(r["rate_limit"] == "missing" for r in routes)}
    level, level_note = risk_level(ctx["counts"]["severity"])
    cats = Counter(r["category"] for r in db.query(
        "SELECT category FROM findings WHERE project_id=? AND status='open' AND category!='prompt_injection'", (pid,)))
    injection = db.scalar("SELECT COUNT(*) FROM findings WHERE project_id=? AND category='prompt_injection'", (pid,))
    return render_template("case.html", **ctx, ov=ov, top=top, surface=surface, level=level, level_note=level_note,
                           readiness=latest_assessment(pid), summary=get_project_summary(pid), cats=cats,
                           injection=injection, llm=get_provider().available())


@bp.route("/cases/<int:pid>/evidence")
def evidence(pid: int):
    ctx = _case_ctx(pid, "evidence")
    findings = [db.row_dict(r, ["source_tools"]) for r in db.query(
        "SELECT * FROM findings WHERE project_id=? ORDER BY (status='open') DESC, priority DESC", (pid,))]
    cats = Counter(f["category"] for f in findings if f["status"] == "open")
    level, level_note = risk_level(ctx["counts"]["severity"])
    return render_template("evidence.html", **ctx, findings=findings, cats=cats, level=level, level_note=level_note,
                           categories=CATEGORIES)


@bp.route("/findings/<int:fid>")
def finding(fid: int):
    f = finding_or_404(fid)
    ctx = _case_ctx(f["project_id"], "evidence")
    evidence = [db.row_dict(r, ["data_json"]) for r in db.query(
        "SELECT * FROM finding_evidence WHERE finding_id=?", (fid,))]
    route = None
    if (f["related_json"] or {}).get("route"):
        route = db.row_dict(db.one("SELECT * FROM routes WHERE id=?", (f["related_json"]["route"],)), ["params_json"])
    patches = [db.row_dict(r, ["blocks_json"]) for r in db.query(
        "SELECT * FROM patches WHERE finding_id=? ORDER BY id DESC", (fid,))]
    for p in patches:
        p["validation"] = db.row_dict(db.one("SELECT * FROM validation_results WHERE patch_id=? ORDER BY id DESC LIMIT 1",
                                             (p["id"],)), ["steps_json"])
    similar = [dict(r) for r in db.query(
        "SELECT id, title, file, line_start, severity FROM findings WHERE project_id=? AND category=? AND id!=? "
        "ORDER BY priority DESC LIMIT 6", (f["project_id"], f["category"], fid))]
    from app.ingest.workspace import read_text, src_dir
    code, start = [], 1
    if f["file"] and f["line_start"]:
        try:
            lines = read_text(src_dir(f["project_id"]), f["file"]).splitlines()
            start = max(1, f["line_start"] - 8)
            end = min(len(lines), (f["line_end"] or f["line_start"]) + 8)
            from app.scanners.base import redact_line
            code = [(i, redact_line(lines[i - 1]) if f["category"] in ("secrets", "weak_credentials") else lines[i - 1])
                    for i in range(start, end + 1)]
        except (OSError, ValueError):
            pass
    return render_template("finding.html", **ctx, f=f, evidence=evidence, route=route, patches=patches,
                           similar=similar, code=code, cat=CATEGORIES.get(f["category"], {}),
                           llm=get_provider().available())


@bp.route("/cases/<int:pid>/attack-surface")
def attack_surface(pid: int):
    ctx = _case_ctx(pid, "surface")
    routes = [db.row_dict(r, ["params_json"]) for r in db.query(
        "SELECT * FROM routes WHERE project_id=? ORDER BY path, method", (pid,))]
    links: dict[int, list] = {}
    for f in db.query("SELECT id, title, severity, related_json FROM findings WHERE project_id=? AND status='open'", (pid,)):
        rid = (db.loads(f["related_json"], {}) or {}).get("route")
        if rid:
            links.setdefault(rid, []).append(dict(f))
    return render_template("attack_surface.html", **ctx, routes=routes, links=links)


@bp.route("/cases/<int:pid>/archives")
def archives(pid: int):
    ctx = _case_ctx(pid, "archives")
    files = [dict(r) for r in db.query("SELECT f.id, f.path, f.language, f.role, f.loc, f.analyzed, f.skipped_reason, "
                                       "(SELECT COUNT(*) FROM findings x WHERE x.project_id=f.project_id AND x.file=f.path "
                                       "AND x.status='open' AND x.category!='prompt_injection') n "
                                       "FROM files f WHERE f.project_id=? ORDER BY f.path", (pid,))]
    return render_template("archives.html", **ctx, files=files, tree=_file_tree(files), selected=request.args.get("file"),
                           line=request.args.get("line", type=int), summary=get_project_summary(pid),
                           ov=project_overview(pid), llm=get_provider().available())


def _file_tree(files: list[dict]) -> list[dict]:
    root: dict = {}
    for f in files:
        parts = f["path"].split("/")
        node = root
        for i, part in enumerate(parts[:-1]):
            node = node.setdefault(part, {"__dir__": "/".join(parts[:i + 1])})
        node[parts[-1]] = {"__file__": f}

    def to_list(d: dict) -> list[dict]:
        dirs, leaves = [], []
        for name, v in sorted(d.items()):
            if name == "__dir__":
                continue
            if "__file__" in v:
                leaves.append({"name": name, "file": v["__file__"], "children": None})
            else:
                dirs.append({"name": name, "path": v["__dir__"], "children": to_list(v)})
        return dirs + leaves
    return to_list(root)


@bp.route("/cases/<int:pid>/casemap")
def casemap(pid: int):
    return render_template("casemap.html", **_case_ctx(pid, "casemap"))


@bp.route("/cases/<int:pid>/assistant")
def assistant(pid: int):
    ctx = _case_ctx(pid, "assistant")
    ctx["index_ready"] = project_index_ready(pid)
    ctx["summary"] = get_project_summary(pid)
    sess = db.one("SELECT id FROM chat_sessions WHERE project_id=? ORDER BY id DESC LIMIT 1", (pid,))
    messages = [db.row_dict(r, ["meta_json"]) for r in db.query(
        "SELECT * FROM chat_messages WHERE session_id=? ORDER BY id", (sess["id"],))] if sess else []
    return render_template("assistant.html", **ctx, messages=messages, session_id=sess["id"] if sess else "",
                           llm=get_provider().available())


@bp.route("/cases/<int:pid>/readiness")
def readiness(pid: int):
    ctx = _case_ctx(pid, "readiness")
    return render_template("readiness.html", **ctx, a=latest_assessment(pid))


@bp.route("/cases/<int:pid>/reports")
def reports(pid: int):
    ctx = _case_ctx(pid, "reports")
    rows = [dict(r) for r in db.query("SELECT * FROM reports WHERE project_id=? ORDER BY id DESC LIMIT 30", (pid,))]
    return render_template("reports.html", **ctx, reports=rows)


@bp.route("/cases/<int:pid>/reports/<int:rid>")
def report_file(pid: int, rid: int):
    get_project(pid)
    p = report_path(rid, pid)
    if not p:
        abort(404, description="Report not found.")
    if p.suffix == ".html" and not request.args.get("download"):
        return send_file(p, mimetype="text/html")
    mime = {".json": "application/json", ".sarif": "application/sarif+json", ".html": "text/html"}.get(p.suffix)
    return send_file(p, mimetype=mime, as_attachment=True, download_name=p.name)


@bp.route("/cases/<int:pid>/delete", methods=["POST"])
def delete_case(pid: int):
    get_project(pid)
    db.execute("DELETE FROM projects WHERE id=?", (pid,))
    shutil.rmtree(project_dir(pid), ignore_errors=True)
    flash("Case deleted, including its workspace copy.", "info")
    return redirect(url_for("pages.cases"))


@bp.route("/toolkit")
def toolkit():
    from app import config
    p = get_provider()
    ok, note = p.available()
    models = []
    if hasattr(p, "inner") and hasattr(p.inner, "list_models"):
        try:
            models = p.inner.list_models()
        except Exception:
            models = []
    calls = db.one("SELECT COUNT(*) n, AVG(latency_ms) avg, SUM(cached) cached FROM llm_calls WHERE cached=0 OR cached=1")
    return render_template("toolkit.html", scanners=scanner_status(), llm_ok=ok, llm_note=note, provider=p,
                           models=models, settings=config.settings, calls=calls)


@bp.app_errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404, message=getattr(e, "description", "Not found.")), 404


@bp.app_errorhandler(400)
def bad_request(e):
    return render_template("error.html", code=400, message=getattr(e, "description", "Bad request.")), 400


@bp.app_errorhandler(413)
def too_large(e):
    from app import config
    return render_template("error.html", code=413,
                           message=f"The upload is larger than {config.settings.max_upload_mb} MB. "
                                   f"Remove build folders and dependencies (node_modules, venv) from the ZIP, "
                                   f"or raise SHERLOCK_MAX_UPLOAD_MB."), 413
