"""Adapters for external analysers (used when installed).

Each adapter maps the tool's JSON into `RawFinding`s with a Sherlock
category; nothing downstream depends on raw tool output."""
from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

from app import config
from app.scanners.base import RawFinding, ScanContext, Scanner, ToolError, redact_line, run_tool

RULES_DIR = Path(__file__).resolve().parent / "rules"
SEV_MAP = {"ERROR": "high", "WARNING": "medium", "INFO": "low",
           "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "CRITICAL": "critical"}

# Bandit test id → (category, cwe)
BANDIT_MAP = {
    "B105": ("secrets", "CWE-798"), "B106": ("secrets", "CWE-798"), "B107": ("secrets", "CWE-798"),
    "B201": ("insecure_config", "CWE-489"), "B104": ("insecure_config", "CWE-605"),
    "B303": ("weak_crypto", "CWE-327"), "B324": ("weak_crypto", "CWE-327"), "B304": ("weak_crypto", "CWE-327"),
    "B305": ("weak_crypto", "CWE-327"), "B311": ("weak_crypto", "CWE-338"), "B413": ("weak_crypto", "CWE-327"),
    "B501": ("insecure_config", "CWE-295"), "B502": ("insecure_config", "CWE-326"),
    "B503": ("insecure_config", "CWE-326"), "B504": ("insecure_config", "CWE-326"),
    "B323": ("insecure_config", "CWE-295"), "B608": ("sqli", "CWE-89"), "B610": ("sqli", "CWE-89"),
    "B611": ("sqli", "CWE-89"),
}
KEYWORD_CATEGORIES = [
    ("sqli", ("sql", "injection-sql", "sqli")), ("secrets", ("secret", "hardcoded", "api-key", "credential")),
    ("weak_crypto", ("md5", "sha1", "crypto", "cipher", "random", "hash")),
    ("insecure_config", ("debug", "cors", "tls", "ssl", "verify")),
    ("info_exposure", ("stack", "traceback", "error-message", "information")),
    ("access_control", ("idor", "authorization", "access-control", "missing-auth")),
]


def _category_from_text(text: str) -> str:
    t = text.lower()
    for cat, words in KEYWORD_CATEGORIES:
        if any(w in t for w in words):
            return cat
    return "other"


def _rel(ctx: ScanContext, p: str) -> str:
    try:
        return Path(p).resolve().relative_to(ctx.root.resolve()).as_posix()
    except ValueError:
        return p.replace("\\", "/")


class SemgrepScanner(Scanner):
    name = "semgrep"
    label = "Semgrep (bundled Sherlock rules)"
    external = True

    def available(self) -> tuple[bool, str]:
        if not config.settings.use_semgrep:
            return False, "disabled by SHERLOCK_USE_SEMGREP=0"
        return (True, "installed") if shutil.which("semgrep") else (False, "not installed (pip install semgrep)")

    def run(self, ctx: ScanContext) -> list[RawFinding]:
        configs = [str(RULES_DIR)]
        extra = os.environ.get("SHERLOCK_SEMGREP_CONFIGS", "").strip()   # e.g. "p/python,p/javascript" (needs network)
        for c in filter(None, (x.strip() for x in extra.split(","))):
            configs.append(c)
        cmd = ["semgrep", "scan", "--json", "--metrics", "off", "--disable-version-check", "--quiet",
               "--timeout", "30", "--max-target-bytes", str(config.settings.max_file_kb * 1024)]
        for c in configs:
            cmd += ["--config", c]
        cmd.append(str(ctx.root))
        code, out, err = run_tool(cmd)
        try:
            data = json.loads(out)
        except ValueError:
            raise ToolError(f"semgrep did not return JSON ({err.strip()[-200:]})")
        if not data.get("results") and data.get("errors") and code not in (0, 1):
            msg = str((data["errors"][0] or {}).get("message", ""))[:200]
            raise ToolError(f"semgrep reported an error: {msg}")
        findings = []
        for r in data.get("results", []):
            meta = (r.get("extra") or {}).get("metadata") or {}
            path = _rel(ctx, r.get("path", ""))
            line = (r.get("start") or {}).get("line")
            end = (r.get("end") or {}).get("line")
            cat = meta.get("sherlock_category") or _category_from_text(r.get("check_id", "") + " " + str(meta.get("cwe", "")))
            cwe = meta.get("cwe")
            if isinstance(cwe, list):
                cwe = cwe[0]
            cwe = (str(cwe).split(":")[0] if cwe else None)
            findings.append(RawFinding(
                category=cat, title=(r.get("extra") or {}).get("message", r.get("check_id", ""))[:140],
                severity=SEV_MAP.get(str((r.get("extra") or {}).get("severity", "")).upper(), "medium"),
                confidence=str(meta.get("confidence", "medium")).lower(), file=path, line_start=line, line_end=end,
                message=(r.get("extra") or {}).get("message", ""), tool="semgrep", rule_id=r.get("check_id", ""),
                cwe=cwe, snippet="\n".join(redact_line(l) for l in ctx.snippet(path, line or 1, end).splitlines())
                if line else None, data={"engine": "semgrep"}, redact=cat == "secrets"))
        return findings


class BanditScanner(Scanner):
    name = "bandit"
    label = "Bandit (Python)"
    external = True

    def available(self) -> tuple[bool, str]:
        if not config.settings.use_bandit:
            return False, "disabled by SHERLOCK_USE_BANDIT=0"
        return (True, "installed") if shutil.which("bandit") else (False, "not installed (pip install bandit)")

    def run(self, ctx: ScanContext) -> list[RawFinding]:
        if not ctx.files_by_lang("Python"):
            return []
        code, out, err = run_tool(["bandit", "-r", str(ctx.root), "-f", "json", "-q"])
        try:
            data = json.loads(out)
        except ValueError:
            raise ToolError(f"bandit did not return JSON ({err.strip()[-200:]})")
        findings = []
        for r in data.get("results", []):
            tid = r.get("test_id", "")
            cat, cwe = BANDIT_MAP.get(tid, ("other", None))
            cwe = cwe or (f"CWE-{(r.get('issue_cwe') or {}).get('id')}" if r.get("issue_cwe") else None)
            path = _rel(ctx, r.get("filename", ""))
            line = r.get("line_number")
            if ctx.is_test(path) and cat == "secrets":
                continue
            findings.append(RawFinding(
                category=cat, title=f"{r.get('test_name', tid).replace('_', ' ').capitalize()} ({tid})",
                severity=SEV_MAP.get(str(r.get("issue_severity", "")).upper(), "medium"),
                confidence=SEV_MAP.get(str(r.get("issue_confidence", "")).upper(), "medium"),
                file=path, line_start=line, message=r.get("issue_text", ""), tool="bandit", rule_id=tid, cwe=cwe,
                snippet="\n".join(redact_line(l) for l in ctx.snippet(path, line or 1).splitlines()) if line else None,
                redact=cat == "secrets"))
        return findings
