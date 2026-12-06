"""Ollama (default) and OpenAI-compatible (LM Studio, llama.cpp server, vLLM)
providers. Plain urllib — no SDK, no cloud API keys."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from app import config
from app.llm.provider import LLMProvider, LLMResult


def _post(url: str, payload: dict, timeout: int) -> dict:
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read(50_000_000))


def _get(url: str, timeout: int = 5) -> dict:
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return json.loads(resp.read(5_000_000))


class OllamaProvider(LLMProvider):
    name = "ollama"

    def __init__(self, model: str, base_url: str):
        super().__init__(model)
        self.base_url = base_url.rstrip("/")

    def list_models(self) -> list[str]:
        data = _get(f"{self.base_url}/api/tags")
        return [m.get("name", "") for m in data.get("models", [])]

    def available(self) -> tuple[bool, str]:
        try:
            names = self.list_models()
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            return False, f"Ollama is not reachable at {self.base_url}"
        wanted = {self.model, f"{self.model}:latest"} if ":" not in self.model else {self.model}
        if not any(n in wanted for n in names):
            return False, f"model '{self.model}' is not pulled (run: ollama pull {self.model})"
        return True, f"Ollama · {self.model}"

    def generate(self, messages, *, model=None, json_schema=None, temperature=0.0, max_tokens=1024) -> LLMResult:
        s = config.settings
        model = model or self.model
        payload = {
            "model": model, "messages": messages, "stream": False,
            "options": {"temperature": temperature, "num_ctx": s.llm_num_ctx, "num_predict": max_tokens},
            "keep_alive": "10m",
        }
        if json_schema:
            payload["format"] = json_schema
        t0 = time.time()
        try:
            data = _post(f"{self.base_url}/api/chat", payload, s.llm_timeout_s)
        except urllib.error.HTTPError as exc:
            body = exc.read(2000).decode("utf-8", "replace")
            return LLMResult("", model, int((time.time() - t0) * 1000), ok=False,
                             error=f"HTTP {exc.code}: {body[:200]}")
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            return LLMResult("", model, int((time.time() - t0) * 1000), ok=False, error=str(exc)[:200])
        return LLMResult(text=(data.get("message") or {}).get("content", ""), model=model,
                         latency_ms=int((time.time() - t0) * 1000),
                         tokens_in=data.get("prompt_eval_count"), tokens_out=data.get("eval_count"))


class OpenAICompatibleProvider(LLMProvider):
    """Any local server exposing /v1/chat/completions (LM Studio, llama.cpp)."""
    name = "openai_compat"

    def __init__(self, model: str, base_url: str):
        super().__init__(model)
        self.base_url = base_url.rstrip("/")

    def available(self) -> tuple[bool, str]:
        try:
            data = _get(f"{self.base_url}/v1/models")
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            return False, f"No OpenAI-compatible server at {self.base_url}"
        ids = [m.get("id") for m in data.get("data", [])]
        if ids and self.model not in ids:
            return False, f"model '{self.model}' not served (available: {', '.join(ids[:5])})"
        return True, f"{self.base_url} · {self.model}"

    def generate(self, messages, *, model=None, json_schema=None, temperature=0.0, max_tokens=1024) -> LLMResult:
        s = config.settings
        model = model or self.model
        payload = {"model": model, "messages": messages, "temperature": temperature, "max_tokens": max_tokens}
        if json_schema:
            payload["response_format"] = {"type": "json_schema",
                                          "json_schema": {"name": "result", "schema": json_schema}}
        t0 = time.time()
        try:
            data = _post(f"{self.base_url}/v1/chat/completions", payload, s.llm_timeout_s)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            return LLMResult("", model, int((time.time() - t0) * 1000), ok=False, error=str(exc)[:200])
        usage = data.get("usage") or {}
        return LLMResult(text=data["choices"][0]["message"]["content"], model=model,
                         latency_ms=int((time.time() - t0) * 1000),
                         tokens_in=usage.get("prompt_tokens"), tokens_out=usage.get("completion_tokens"))
