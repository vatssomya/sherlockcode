"""AI explanations of files and the project, cached by content hash so
they are generated once and reused by every lens."""
from __future__ import annotations

import hashlib
import threading

from app import config, db
from app.context.retrieval import Pack, file_blocks
from app.llm.guard import DataBlock, PromptBuilder
from app.llm.schemas import FileSummaryOut, ProjectSummaryOut
from app.llm.service import PROMPT_VERSIONS, run_task
from app.understanding.facts import overview_text, project_overview

FILE_RULES = """Explain this file for a developer who has never seen the project. Use the facts \
block (extracted by static analysis) as ground truth for names, imports and callers; do not \
invent functions or files. Keep the summary to 3-6 sentences. key_functions items are \
objects {"name": ..., "does": ...}. Return JSON only."""

PROJECT_RULES = """Summarise the whole project from the facts provided (inventory, structure, \
routes, module summaries). Describe only what the facts support; say "not detected" rather \
than guessing. Return JSON only."""

_project_locks: dict[int, threading.Lock] = {}
_project_locks_guard = threading.Lock()


def _project_lock(project_id: int) -> threading.Lock:
    with _project_locks_guard:
        return _project_locks.setdefault(project_id, threading.Lock())


def _cached(project_id: int, target: str, content_hash: str, task: str) -> dict | None:
    row = db.one("SELECT json FROM summaries WHERE project_id=? AND target=? AND content_hash=? AND model=? "
                 "AND prompt_version=?", (project_id, target, content_hash, config.settings.model_for(task),
                                          PROMPT_VERSIONS[task]))
    return db.loads(row["json"]) if row else None


def _store(project_id, target, content_hash, task, data) -> None:
    db.execute("INSERT OR REPLACE INTO summaries(project_id, target, content_hash, model, prompt_version, json) "
               "VALUES (?,?,?,?,?,?)", (project_id, target, content_hash, config.settings.model_for(task),
                                       PROMPT_VERSIONS[task], db.dumps(data)))


def get_file_summary(project_id: int, path: str) -> dict | None:
    f = db.one("SELECT sha256 FROM files WHERE project_id=? AND path=?", (project_id, path))
    if not f:
        return None
    row = db.one("SELECT json, model FROM summaries WHERE project_id=? AND target=? AND content_hash=? "
                 "ORDER BY id DESC LIMIT 1", (project_id, path, f["sha256"]))
    if not row:
        return None
    d = db.loads(row["json"]) or {}
    d["_model"] = row["model"]
    return d


def explain_file(project_id: int, path: str, force: bool = False) -> dict:
    with _project_lock(project_id):
        return _explain_file(project_id, path, force)


def _explain_file(project_id: int, path: str, force: bool = False) -> dict:
    f = db.one("SELECT sha256 FROM files WHERE project_id=? AND path=? AND analyzed=1", (project_id, path))
    if not f:
        return {"ok": False, "error": "file not analysed"}
    if not force and (hit := _cached(project_id, path, f["sha256"], "file_summary")):
        return {"ok": True, "summary": hit, "cached": True}
    pack = Pack(budget=config.settings.context_budget_chars)
    file_blocks(project_id, path, pack)
    pb = PromptBuilder()
    msgs = pb.messages(f"Explain the file {path}.", pack.blocks, FILE_RULES)
    res = run_task("file_summary", msgs, schema=FileSummaryOut, project_id=project_id, use_cache=not force,
                   temperature=0.2, max_tokens=1100)
    if not res.ok:
        return {"ok": False, "error": res.error}
    data = res.data.model_dump()
    _store(project_id, path, f["sha256"], "file_summary", data)
    return {"ok": True, "summary": data, "cached": res.cached}


def project_hash(project_id: int) -> str:
    rows = db.query("SELECT sha256 FROM files WHERE project_id=? AND analyzed=1 ORDER BY path", (project_id,))
    return hashlib.sha256("".join(r["sha256"] or "" for r in rows).encode()).hexdigest()


def get_project_summary(project_id: int) -> dict | None:
    row = db.one("SELECT json, model FROM summaries WHERE project_id=? AND target='project' AND content_hash=? "
                 "ORDER BY id DESC LIMIT 1", (project_id, project_hash(project_id)))
    if not row:
        return None
    d = db.loads(row["json"]) or {}
    d["_model"] = row["model"]
    return d


def explain_project(project_id: int, force: bool = False) -> dict:
    with _project_lock(project_id):
        return _explain_project(project_id, force)


def _explain_project(project_id: int, force: bool = False) -> dict:
    h = project_hash(project_id)
    if not force and (hit := _cached(project_id, "project", h, "project_summary")):
        return {"ok": True, "summary": hit, "cached": True}
    ov = project_overview(project_id)
    blocks = [DataBlock("facts", overview_text(ov))]
    for m in ov["key_modules"][:8]:
        s = get_file_summary(project_id, m["path"])
        if s:
            blocks.append(DataBlock("summary", f"{m['path']}: {s.get('purpose', '')} {s.get('summary', '')}"[:900],
                                    m["path"]))
    pb = PromptBuilder()
    msgs = pb.messages("Explain this entire project: stack, architecture, data flow, authentication.",
                       blocks, PROJECT_RULES)
    res = run_task("project_summary", msgs, schema=ProjectSummaryOut, project_id=project_id,
                   use_cache=not force, temperature=0.2, max_tokens=1200)
    if not res.ok:
        return {"ok": False, "error": res.error}
    data = res.data.model_dump()
    _store(project_id, "project", h, "project_summary", data)
    return {"ok": True, "summary": data, "cached": res.cached}


def initial_summaries(project_id: int) -> int:
    """Budgeted background work: the most important files, then the project."""
    return generate_repository_understanding(project_id)["completed"]


def generate_repository_understanding(project_id: int, progress=None) -> dict:
    """Generate cached summaries on demand and report background-task progress."""
    n = config.settings.summary_max_files
    rows = db.query(
        "SELECT f.path, f.sha256 FROM files f WHERE f.project_id=? AND f.analyzed=1 "
        "AND f.language IN ('Python','JavaScript','TypeScript') AND f.role NOT IN ('test','config') "
        "ORDER BY (f.role='route') DESC, (SELECT COUNT(*) FROM relationships r WHERE r.project_id=f.project_id "
        "AND r.dst_file=f.path) DESC, f.loc DESC LIMIT ?", (project_id, n))
    total = len(rows) + 1
    cached_files = {r["path"]: bool(_cached(project_id, r["path"], r["sha256"], "file_summary"))
                    for r in rows}
    cached_project = bool(_cached(project_id, "project", project_hash(project_id), "project_summary"))
    availability_error = None
    if not cached_project or any(not cached_files.get(r["path"]) for r in rows):
        from app.llm.registry import get_provider
        available, note = get_provider().available()
        if not available:
            availability_error = note

    completed = generated = reused = 0
    failures = []
    for r in rows:
        if not cached_files.get(r["path"]) and availability_error:
            result = {"ok": False, "error": availability_error}
        else:
            result = explain_file(project_id, r["path"])
        if result.get("ok"):
            completed += 1
            if result.get("cached"):
                reused += 1
            else:
                generated += 1
        else:
            failures.append({"target": r["path"], "error": result.get("error", "summary failed")})
        if progress:
            processed = completed + len(failures)
            progress({"completed": processed, "total": total,
                      "message": f"Processed {r['path']} ({processed} of {total})"})

    if not cached_project and availability_error:
        result = {"ok": False, "error": availability_error}
    else:
        result = explain_project(project_id)
    if result.get("ok"):
        completed += 1
        if result.get("cached"):
            reused += 1
        else:
            generated += 1
    else:
        failures.append({"target": "project", "error": result.get("error", "summary failed")})
    if progress:
        progress({"completed": total, "total": total, "message": "Repository understanding finished"})
    return {"completed": completed, "total": total, "generated": generated, "reused": reused,
            "failed": failures}
