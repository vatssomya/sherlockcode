"""Builds the configured provider; caches availability briefly so pages
don't block on Ollama on every request."""
from __future__ import annotations

import threading
import time

from app import config
from app.llm.ollama import OllamaProvider, OpenAICompatibleProvider
from app.llm.provider import LLMProvider, NullProvider

_override: LLMProvider | None = None
_cache: dict = {"t": 0.0, "value": None, "key": None}
_lock = threading.Lock()


def set_provider(provider: LLMProvider | None) -> None:
    """Tests / evaluation can inject a provider (e.g. a fake)."""
    global _override
    _override = provider
    _cache["t"] = 0.0


class _CachedAvailability(LLMProvider):
    def __init__(self, inner: LLMProvider):
        super().__init__(inner.model)
        self.inner = inner
        self.name = inner.name

    def available(self):
        key = (self.inner.name, self.inner.model, getattr(self.inner, "base_url", ""))
        with _lock:
            if _cache["key"] == key and time.time() - _cache["t"] < 20:
                return _cache["value"]
        value = self.inner.available()
        with _lock:
            _cache.update(t=time.time(), value=value, key=key)
        return value

    def generate(self, messages, **kw):
        return self.inner.generate(messages, **kw)

    def __getattr__(self, item):
        return getattr(self.inner, item)


def get_provider() -> LLMProvider:
    if _override is not None:
        return _override
    s = config.settings
    kind = (s.llm_provider or "ollama").lower()
    if kind == "none":
        return NullProvider(s.llm_model)
    if kind in ("openai_compat", "lmstudio", "llamacpp"):
        return _CachedAvailability(OpenAICompatibleProvider(s.llm_model, s.llm_base_url))
    return _CachedAvailability(OllamaProvider(s.llm_model, s.llm_base_url))


def reset_cache() -> None:
    _cache["t"] = 0.0
