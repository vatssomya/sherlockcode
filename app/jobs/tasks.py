"""Short-lived background tasks for slow, user-triggered operations (AI
triage, explanations, chat answers, fix generation). The browser polls
/api/tasks/<id>. State is in memory: these tasks are interactive and are
safe to lose on restart (results that matter are persisted by the task)."""
from __future__ import annotations

import threading
import time
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor

from app import db

_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="sherlock-task")
_understanding_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="sherlock-understanding")
_tasks: dict[str, dict] = {}
_unique_tasks: dict[str, str] = {}
_lock = threading.Lock()


def start(kind: str, fn, *args, unique_key: str | None = None,
          report_progress: bool = False, **kwargs) -> str:
    with _lock:
        if unique_key and unique_key in _unique_tasks:
            existing = _tasks.get(_unique_tasks[unique_key])
            if existing and existing["status"] == "running":
                return existing["id"]
        tid = uuid.uuid4().hex[:16]
        _tasks[tid] = {"id": tid, "kind": kind, "status": "running", "result": None, "error": None,
                       "started": time.time()}
        if unique_key:
            _unique_tasks[unique_key] = tid
        # forget tasks older than an hour
        for k in [k for k, v in _tasks.items() if time.time() - v["started"] > 3600]:
            _tasks.pop(k, None)

    def update_progress(value):
        with _lock:
            if tid in _tasks:
                _tasks[tid]["progress"] = value

    def run():
        try:
            if report_progress:
                result = fn(*args, progress=update_progress, **kwargs)
            else:
                result = fn(*args, **kwargs)
            with _lock:
                _tasks[tid].update(status="done", result=result)
        except Exception as exc:
            traceback.print_exc()
            with _lock:
                _tasks[tid].update(status="failed", error=f"{type(exc).__name__}: {exc}"[:500])
        finally:
            if unique_key:
                with _lock:
                    if _unique_tasks.get(unique_key) == tid:
                        _unique_tasks.pop(unique_key, None)
            db.close_thread_conn()

    pool = _understanding_pool if kind == "understanding" else _pool
    pool.submit(run)
    return tid


def get(tid: str) -> dict | None:
    with _lock:
        t = _tasks.get(tid)
        if not t:
            return None
        out = dict(t)
    out["elapsed"] = round(time.time() - out["started"], 1)
    return out
