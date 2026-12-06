"""Single entry point for every LLM task: caching, logging, structured
output validation with one corrective retry."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Type

from pydantic import BaseModel, ValidationError

from app import config, db
from app.llm.registry import get_provider

PROMPT_VERSIONS = {
    "triage": "triage-v3", "file_summary": "file-v2", "project_summary": "project-v2",
    "chat": "chat-v2", "fix": "fix-v2", "review": "review-v2", "llm_only": "llmonly-v1",
    "flow": "flow-v1", "readiness": "readiness-v1",
}


@dataclass
class TaskResult:
    ok: bool
    data: Any = None           # validated model (structured) or text
    text: str = ""
    error: str | None = None
    model: str | None = None
    cached: bool = False
    latency_ms: int = 0


def extract_json(text: str) -> Any:
    text = (text or "").strip()
    fence = re.search(r"```(?:json)?\s*(.+?)```", text, re.S)
    if fence:
        text = fence.group(1).strip()
    try:
        return json.loads(text)
    except ValueError:
        pass
    start = min([i for i in (text.find("{"), text.find("[")) if i != -1], default=-1)
    if start == -1:
        raise ValueError("no JSON object in model output")
    depth, in_str, esc = 0, False, False
    for i in range(start, len(text)):
        c = text[i]
        if in_str:
            esc = (c == "\\") and not esc
            if c == '"' and not esc:
                in_str = False
            continue
        if c == '"':
            in_str = True
        elif c in "{[":
            depth += 1
        elif c in "}]":
            depth -= 1
            if depth == 0:
                return json.loads(text[start:i + 1])
    raise ValueError("unterminated JSON in model output")


def run_task(task: str, messages: list[dict], *, schema: Type[BaseModel] | None = None,
             temperature: float = 0.0, max_tokens: int = 1200, project_id: int | None = None,
             use_cache: bool = True) -> TaskResult:
    provider = get_provider()
    ok, note = provider.available()
    if not ok:
        return TaskResult(False, error=note)
    model = config.settings.model_for(task)
    version = PROMPT_VERSIONS.get(task, task)
    # the nonce changes per call, so cache on the content with the nonce normalised
    canon = re.sub(r"DATA-[0-9a-f]{12}", "DATA-x", json.dumps(messages, sort_keys=True))
    key = hashlib.sha256(f"{task}|{version}|{model}|{temperature}|{canon}".encode()).hexdigest()
    if use_cache:
        row = db.one("SELECT output FROM llm_calls WHERE input_hash=? AND ok=1 ORDER BY id DESC LIMIT 1", (key,))
        if row:
            db.insert("llm_calls", {"task": task, "model": model, "prompt_version": version, "input_hash": key,
                                    "output": None, "ok": 1, "cached": 1, "latency_ms": 0, "project_id": project_id})
            return _finish(row["output"], schema, model, cached=True)

    schema_json = schema.model_json_schema() if schema else None
    res = provider.generate(messages, model=model, json_schema=schema_json, temperature=temperature,
                            max_tokens=max_tokens)
    if res.ok and schema:
        parsed = _finish(res.text, schema, model)
        if not parsed.ok:   # one corrective retry with the validation error
            retry_msgs = messages + [{"role": "assistant", "content": res.text[:4000]},
                                     {"role": "user", "content": f"Your output was invalid: {parsed.error}. "
                                      "Return ONLY valid JSON matching the schema."}]
            res2 = provider.generate(retry_msgs, model=model, json_schema=schema_json,
                                     temperature=temperature, max_tokens=max_tokens)
            res2.latency_ms += res.latency_ms
            res = res2
    _log(task, model, version, key, res, project_id)
    if not res.ok:
        return TaskResult(False, error=res.error or "model error", model=model, latency_ms=res.latency_ms)
    out = _finish(res.text, schema, model)
    out.latency_ms = res.latency_ms
    if not out.ok:
        db.execute("UPDATE llm_calls SET ok=0, error=? WHERE input_hash=? AND ok=1", (out.error, key))
    return out


def _finish(text: str, schema, model, cached: bool = False) -> TaskResult:
    if schema is None:
        return TaskResult(True, data=text, text=text, model=model, cached=cached)
    try:
        data = schema.model_validate(extract_json(text))
    except (ValueError, ValidationError) as exc:
        return TaskResult(False, text=text, error=f"invalid structured output: {str(exc)[:300]}", model=model)
    return TaskResult(True, data=data, text=text, model=model, cached=cached)


def _log(task, model, version, key, res, project_id):
    db.insert("llm_calls", {
        "task": task, "model": model, "prompt_version": version, "input_hash": key,
        "output": res.text if res.ok else None, "ok": int(res.ok), "cached": 0, "latency_ms": res.latency_ms,
        "tokens_in": res.tokens_in, "tokens_out": res.tokens_out, "error": res.error, "project_id": project_id})
