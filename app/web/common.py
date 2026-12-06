"""Helpers shared by page and API routes."""
from __future__ import annotations

import re
import secrets
from pathlib import Path

from flask import abort

from app import config, db
from app.ingest.github import IngestError, parse_github_url
from app.ingest.workspace import safe_filename
from app.jobs.pipeline import run_analysis
from app.jobs.runner import create_job, submit


def get_project(pid: int) -> dict:
    p = db.row_dict(db.one("SELECT * FROM projects WHERE id=? AND source_type!='shadow'", (pid,)),
                    ["inventory_json", "profile_json"])
    if not p:
        abort(404, description="Case not found.")
    return p


def latest_job(pid: int) -> dict | None:
    return db.row_dict(db.one("SELECT * FROM analysis_jobs WHERE project_id=? ORDER BY id DESC LIMIT 1", (pid,)),
                       ["stages_json", "tools_json", "coverage_json"])


def project_index_ready(pid: int) -> bool:
    job = latest_job(pid)
    if job:
        stages = job.get("stages_json") or []
        indexing = next((stage for stage in stages if stage.get("key") == "indexing"), None)
        if indexing:
            return indexing.get("status") in ("done", "partial")
        if job["status"] not in ("complete", "partial"):
            return False
    status = db.scalar("SELECT status FROM projects WHERE id=?", (pid,))
    return status in ("complete", "partial", "shadow") and bool(
        db.scalar("SELECT COUNT(*) FROM files WHERE project_id=? AND analyzed=1", (pid,)))


def start_investigation(source_type: str, url: str | None = None, upload=None) -> tuple[int, int]:
    """Validate the submission, create the case and start the pipeline.
    Raises IngestError with a user-facing message."""
    upload_path, filename, name = None, None, None
    if source_type == "github":
        ref = parse_github_url(url or "")
        name, url = ref.repo, ref.url
    elif source_type in ("zip", "file"):
        if upload is None or not upload.filename:
            raise IngestError("Choose a file to upload.")
        filename = safe_filename(upload.filename)
        if source_type == "zip" and not filename.lower().endswith(".zip"):
            raise IngestError("Upload a .zip archive of your project.")
        tmp_dir = config.settings.workspace_dir / "uploads"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        upload_path = tmp_dir / f"{secrets.token_hex(8)}-{filename}"
        upload.save(str(upload_path))
        if upload_path.stat().st_size == 0:
            upload_path.unlink(missing_ok=True)
            raise IngestError("The uploaded file is empty.")
        name = re.sub(r"\.zip$", "", filename, flags=re.I) if source_type == "zip" else filename
    elif source_type == "demo":
        name = "ShopApp (demo)"
    else:
        raise IngestError("Choose how to submit your project.")
    pid = db.insert("projects", {"name": name[:120], "source_type": source_type,
                                 "source_ref": url or filename or "built-in demo", "status": "queued"})
    jid = create_job(pid)
    submit(jid, run_analysis, pid, source_type, url, str(upload_path) if upload_path else None, filename)
    return pid, jid


def finding_or_404(fid: int) -> dict:
    f = db.row_dict(db.one("SELECT * FROM findings WHERE id=?", (fid,)),
                    ["source_tools", "rule_ids", "trail_json", "related_json", "ai_json"])
    if not f:
        abort(404, description="Evidence not found.")
    get_project(f["project_id"])
    return f
