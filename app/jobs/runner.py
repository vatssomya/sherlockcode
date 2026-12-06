from __future__ import annotations

import threading
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from app import db

STAGES = [
    ("fetching", "Fetching"), ("inventory", "Inventory"), ("parsing", "Parsing"),
    ("indexing", "Indexing"), ("scanning", "Scanning"), ("correlating", "Correlating"),
    ("ai_triage", "AI Triage"), ("understanding", "Understanding"),
    ("readiness", "Readiness Assessment"), ("complete", "Complete"),
]

_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="sherlock-job")
_lock = threading.Lock()


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def create_job(project_id: int) -> int:
    stages = [{"key": k, "label": l, "status": "pending", "detail": "", "started": None, "finished": None}
              for k, l in STAGES]
    return db.insert("analysis_jobs", {"project_id": project_id, "status": "queued",
                                       "stage": "fetching", "stages_json": db.dumps(stages)})


def get_job(job_id: int) -> dict | None:
    return db.row_dict(db.one("SELECT * FROM analysis_jobs WHERE id=?", (job_id,)),
                       ["stages_json", "tools_json", "coverage_json"])


def set_stage(job_id: int, key: str, status: str, detail: str = "") -> None:
    with _lock:
        job = get_job(job_id)
        if not job:
            return
        stages = job["stages_json"]
        for s in stages:
            if s["key"] == key:
                s["status"] = status
                if detail:
                    s["detail"] = detail
                if status == "running" and not s["started"]:
                    s["started"] = now()
                if status in ("done", "skipped", "failed", "partial"):
                    s["finished"] = now()
        fields = {"stages_json": db.dumps(stages)}
        if status == "running":
            fields["stage"] = key
            fields["status"] = "running"
        db.update("analysis_jobs", job_id, fields)


def update_job(job_id: int, **fields) -> None:
    for k in ("tools_json", "coverage_json"):
        if k in fields and not isinstance(fields[k], str):
            fields[k] = db.dumps(fields[k])
    db.update("analysis_jobs", job_id, fields)


def submit(job_id: int, fn, *args) -> None:
    def _wrapped():
        try:
            fn(job_id, *args)
        except Exception as exc:  # last-resort guard: never leave a job "running"
            traceback.print_exc()
            update_job(job_id, status="failed", error=f"{type(exc).__name__}: {exc}"[:500], finished_at=now())
        finally:
            db.close_thread_conn()
    _executor.submit(_wrapped)


def mark_interrupted_jobs() -> None:
    db.execute("UPDATE analysis_jobs SET status='interrupted', error='Sherlock Code was restarted during this "
               "analysis. Start a new investigation to finish it.' WHERE status IN ('queued','running')")
