"""Broken access control / IDOR (CWE-639, CWE-862) and missing rate limiting
(CWE-307, CWE-770) — both derived from the extracted route table (the
Attack Surface Map), never invented by the LLM.

IDOR findings are *candidates*: static analysis can show that an object is
loaded by an ID without an ownership check in the handler, but cannot prove
the object is private. They are flagged for AI triage and human review."""
from __future__ import annotations

import re

from app.indexer.common import AUTH_PATH_RE, SENSITIVE_PATH_RE
from app.scanners.base import RawFinding, ScanContext, Scanner

ADMIN_PATH_RE = re.compile(r"(admin|debug|internal|actuator|console|manage|metrics|dump|backup|export)", re.I)
BRUTE_FORCE_PATH_RE = re.compile(r"(login|signin|sign-in|log-in|token|otp|2fa|mfa|verify|reset|forgot|password)", re.I)


def _route_label(r) -> str:
    return f"{r['method']} {r['path']}"


def _handler_line(ctx: ScanContext, r) -> int:
    sym = None
    for s in ctx.symbols(r["file"]):
        if s["qualname"] == r["handler"]:
            sym = s
    return sym["line_start"] if sym else r["line"]


class AccessControlScanner(Scanner):
    name = "sherlock-access"
    label = "Sherlock attack-surface checks (access control, rate limiting)"

    def run(self, ctx: ScanContext) -> list[RawFinding]:
        out = []
        for r in ctx.routes:
            if ctx.is_test(r["file"]):
                continue
            line = _handler_line(ctx, r)
            label = _route_label(r)
            related = {"route": r["id"]}
            if r["authz"] == "missing":
                out.append(RawFinding(
                    category="access_control", title=f"Possible IDOR: {label} has no ownership check",
                    severity="high", confidence="medium", file=r["file"], line_start=line,
                    message=(f"{label} loads data using an identifier from the URL. "
                             f"{r['authz_evidence']}. Any {'signed-in ' if r['auth'] == 'required' else ''}user "
                             f"could change the ID to read another user's data. Authentication: {r['auth']} "
                             f"({r['auth_evidence']})."),
                    tool="sherlock", rule_id="idor-candidate", cwe="CWE-639", is_candidate=True,
                    snippet=ctx.snippet(r["file"], line, line + 8, pad=0), related=related))
            if r["auth"] == "public" and not AUTH_PATH_RE.search(r["path"]):
                admin = ADMIN_PATH_RE.search(r["path"])
                sensitive = SENSITIVE_PATH_RE.search(r["path"])
                state_change = r["method"] in ("POST", "PUT", "PATCH", "DELETE") and r["db_access"]
                if admin or (sensitive and r["db_access"]):
                    out.append(RawFinding(
                        category="access_control",
                        title=f"Sensitive endpoint without authentication: {label}",
                        severity="high" if admin else "medium", confidence="medium", file=r["file"],
                        line_start=line,
                        message=(f"{label} looks {'administrative' if admin else 'sensitive'} and "
                                 f"{'reads or changes stored data' if r['db_access'] else 'is reachable'}, but no "
                                 f"authentication was found ({r['auth_evidence']})."),
                        tool="sherlock", rule_id="missing-authentication", cwe="CWE-306", is_candidate=True,
                        snippet=ctx.snippet(r["file"], line, line + 8, pad=0), related=related))
                elif state_change:
                    out.append(RawFinding(
                        category="access_control", title=f"State-changing endpoint without authentication: {label}",
                        severity="medium", confidence="low", file=r["file"], line_start=line,
                        message=f"{label} modifies stored data and no authentication was found. "
                                f"This may be intended (e.g. a public form) — confirm.",
                        tool="sherlock", rule_id="unauthenticated-write", cwe="CWE-306", is_candidate=True,
                        snippet=ctx.snippet(r["file"], line, line + 8, pad=0), related=related))
            if BRUTE_FORCE_PATH_RE.search(r["path"]) and r["rate_limit"] == "missing" and \
                    r["method"] in ("POST", "PUT", "ANY", "PATCH") and "logout" not in r["path"].lower():
                out.append(RawFinding(
                    category="rate_limiting", title=f"No rate limiting on {label}",
                    severity="medium", confidence="medium", file=r["file"], line_start=line,
                    message=(f"{label} handles credentials or one-time codes, and no application-level rate "
                             f"limit was found (no limiter decorator/middleware and no global limiter). Attackers "
                             f"can guess passwords or codes without restriction. A reverse proxy or API gateway "
                             f"may still apply limits — that is not visible in the code."),
                    tool="sherlock", rule_id="missing-rate-limit", cwe="CWE-307",
                    snippet=ctx.snippet(r["file"], line, line + 6, pad=0), related=related))
        return out
