"""Test helpers: isolated workspace/DB per test module and a fake LLM."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from app.llm.provider import LLMProvider, LLMResult

REPO = Path(__file__).resolve().parent.parent


class IsolatedTest(unittest.TestCase):
    """Each test class gets its own workspace + SQLite DB."""
    llm_provider = "none"

    @classmethod
    def setUpClass(cls):
        cls._tmp = Path(tempfile.mkdtemp(prefix="sherlock-test-"))
        cls._old_env = {k: os.environ.get(k) for k in ("SHERLOCK_WORKSPACE", "SHERLOCK_DB", "SHERLOCK_LLM_PROVIDER")}
        os.environ["SHERLOCK_WORKSPACE"] = str(cls._tmp / "ws")
        os.environ["SHERLOCK_DB"] = str(cls._tmp / "ws" / "test.db")
        os.environ["SHERLOCK_LLM_PROVIDER"] = cls.llm_provider
        from app import config, db
        db.close_thread_conn()
        config.reload_settings()
        config.settings.ensure_dirs()
        db.init_db()
        from app.llm.registry import set_provider
        set_provider(None)

    @classmethod
    def tearDownClass(cls):
        from app import config, db
        from app.llm.registry import set_provider
        set_provider(None)
        db.close_thread_conn()
        for k, v in cls._old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        config.reload_settings()
        shutil.rmtree(cls._tmp, ignore_errors=True)

    def analyse_demo(self) -> int:
        from app.validation.validate import analyse_directory
        return analyse_directory(REPO / "demo_repo", "demo-test")

    def analyse_dir(self, path: Path, name="t") -> int:
        from app.validation.validate import analyse_directory
        return analyse_directory(path, name)

    def write_project(self, files: dict[str, str]) -> Path:
        d = Path(tempfile.mkdtemp(dir=self._tmp))
        for rel, text in files.items():
            p = d / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        return d


class FakeLLM(LLMProvider):
    """Deterministic stand-in for Ollama. `responses` maps a task keyword found
    in the system/user prompt (or the schema title) to a JSON-able object or a
    callable(messages) -> str."""
    name = "fake"

    def __init__(self, responses: dict | None = None, available=True):
        super().__init__("fake-model")
        self.responses = responses or {}
        self.calls: list[list[dict]] = []
        self._available = available

    def available(self):
        return (True, "fake") if self._available else (False, "fake offline")

    def generate(self, messages, *, model=None, json_schema=None, temperature=0.0, max_tokens=1024):
        self.calls.append(messages)
        title = (json_schema or {}).get("title", "")
        key = title or "text"
        resp = self.responses.get(key, self.responses.get("*"))
        if callable(resp):
            resp = resp(messages)
        if resp is None:
            resp = {"TriageOut": {"verdict": "likely_true", "severity": "high", "confidence": "high",
                                  "reason": "Default fake reasoning for tests.", "remediation": "Fix it."},
                    "ReviewOut": {"addresses_root_cause": True, "introduces_new_issue": False,
                                  "behaviour_change": "none", "comments": "ok"},
                    "FileSummaryOut": {"purpose": "Test purpose.", "summary": "A file used in tests, summarised."},
                    "ProjectSummaryOut": {"overview": "A demo shop application used in tests."},
                    "LLMOnlyOut": {"findings": []},
                    "text": "The answer is in `shopapp/db.py:16`."}.get(key, {})
        text = resp if isinstance(resp, str) else json.dumps(resp)
        return LLMResult(text=text, model=model or self.model, latency_ms=1, tokens_in=10, tokens_out=10)
