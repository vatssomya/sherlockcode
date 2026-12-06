"""LLM provider abstraction. The application only talks to `LLMProvider`;
switching from Ollama to another local runtime is a configuration change."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class LLMResult:
    text: str
    model: str
    latency_ms: int
    tokens_in: int | None = None
    tokens_out: int | None = None
    ok: bool = True
    error: str | None = None


class LLMProvider:
    name = "base"

    def __init__(self, model: str = ""):
        self.model = model

    def available(self) -> tuple[bool, str]:
        raise NotImplementedError

    def generate(self, messages: list[dict], *, model: str | None = None, json_schema: dict | None = None,
                 temperature: float = 0.0, max_tokens: int = 1024) -> LLMResult:
        raise NotImplementedError


class NullProvider(LLMProvider):
    """Used when AI is switched off (SHERLOCK_LLM_PROVIDER=none)."""
    name = "none"

    def available(self) -> tuple[bool, str]:
        return False, "AI disabled by configuration (SHERLOCK_LLM_PROVIDER=none)"

    def generate(self, messages, **kw) -> LLMResult:
        return LLMResult("", self.model, 0, ok=False, error="AI disabled")
