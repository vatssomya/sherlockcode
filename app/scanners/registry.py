"""The ordered list of scanners used by the pipeline and evaluation."""
from __future__ import annotations

from app.scanners.access import AccessControlScanner
from app.scanners.config_scan import ConfigScanner
from app.scanners.crypto import CryptoScanner
from app.scanners.deps import DependencyScanner
from app.scanners.exposure import ExposureScanner
from app.scanners.external import BanditScanner, SemgrepScanner
from app.scanners.prompt_injection import PromptInjectionScanner
from app.scanners.secrets import SecretScanner
from app.scanners.sqli import SqlInjectionScanner


def builtin_scanners():
    return [SecretScanner(), SqlInjectionScanner(), AccessControlScanner(), ExposureScanner(),
            CryptoScanner(), ConfigScanner(), DependencyScanner(), PromptInjectionScanner()]


def external_scanners():
    return [SemgrepScanner(), BanditScanner()]


def all_scanners():
    return builtin_scanners() + external_scanners()


def scanner_status() -> list[dict]:
    out = []
    for s in all_scanners():
        ok, note = s.available()
        out.append({"name": s.name, "label": s.label, "external": s.external, "available": ok, "note": note})
    return out
