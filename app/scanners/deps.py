from __future__ import annotations

import json
import re
import shutil
import urllib.request
from pathlib import Path

from app import config
from app.scanners.base import RawFinding, ScanContext, Scanner, ToolError, run_tool

ADVISORY_FILE = Path(__file__).resolve().parent / "data" / "advisories.json"
SEV_ORDER = ["critical", "high", "medium", "low"]


def parse_version(v: str) -> tuple:
    v = (v or "").strip().lstrip("v=^~<>! ")
    parts = []
    for p in re.split(r"[.\-+]", v):
        m = re.match(r"(\d+)", p)
        if m:
            parts.append(int(m.group(1)))
        else:
            break
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:4])


def in_range(version: str, ranges: list[list[str]]) -> bool:
    pv = parse_version(version)
    for lo, hi in ranges:
        if parse_version(lo) <= pv < parse_version(hi):
            return True
    return False


def min_version_from_spec(spec: str) -> str | None:
    """Lower bound implied by ^1.2.3 / ~1.2.3 / >=1.2.3 / 1.2.x."""
    if not spec:
        return None
    m = re.search(r"(?:\^|~|>=|==|~=)?\s*v?(\d+(?:\.\d+){0,3})", spec)
    if not m or "<" in spec.split(m.group(0))[0]:
        return None
    return m.group(1)


def load_advisories() -> list[dict]:
    try:
        return json.loads(ADVISORY_FILE.read_text(encoding="utf-8"))["advisories"]
    except (OSError, ValueError, KeyError):
        return []


class DependencyScanner(Scanner):
    name = "sherlock-deps"
    label = "Dependency vulnerabilities"

    def __init__(self):
        self.source = "bundled advisory snapshot"

    def run(self, ctx: ScanContext) -> list[RawFinding]:
        deps = ctx.dependencies
        if not deps:
            return []
        if shutil.which("osv-scanner"):
            try:
                found = self._osv_scanner(ctx)
                self.source = "osv-scanner"
                return found
            except ToolError:
                pass
        if config.settings.osv_online:
            try:
                found = self._osv_api(ctx, deps)
                self.source = "OSV.dev API"
                return found
            except Exception:
                pass
        self.source = "bundled advisory snapshot"
        return self._bundled(ctx, deps)

    # ---- finding helper -------------------------------------------------------------
    def _f(self, ctx, dep, adv_id, sev, summary, exact: bool, fixed: str | None, tool: str) -> RawFinding:
        manifest = dep["manifest"]
        line = 1
        for i, l in enumerate(ctx.lines(manifest), 1):
            if re.search(rf"(^|[\"'\s]){re.escape(dep['name'])}([\"'\s=<>~^!:\[]|$)", l, re.I):
                line = i
                break
        version = dep["version"] or dep["spec"] or "unpinned"
        msg = (f"{dep['name']} {version} ({dep['ecosystem']}) is affected by {adv_id}: {summary}"
               + (f" Fixed in {fixed}." if fixed else "")
               + ("" if exact else " The manifest only gives a minimum version, so the installed version may "
                                    "differ — pin versions with a lockfile to be sure."))
        return RawFinding(category="vulnerable_dependency", title=f"Vulnerable dependency: {dep['name']} ({adv_id})",
                          severity=sev if exact else ({"critical": "high", "high": "medium"}.get(sev, "low")),
                          confidence="high" if exact else "low", file=manifest, line_start=line,
                          message=msg, tool=tool, rule_id=adv_id, cwe="CWE-1395",
                          snippet=ctx.snippet(manifest, line, pad=1),
                          data={"package": dep["name"], "version": version, "advisory": adv_id,
                                "fixed": fixed, "ecosystem": dep["ecosystem"], "pinned": exact})

    # ---- bundled snapshot ---------------------------------------------------------------
    def _bundled(self, ctx, deps) -> list[RawFinding]:
        advisories = load_advisories()
        out = []
        for dep in deps:
            version, exact = dep["version"], bool(dep["version"])
            if not version:
                version = min_version_from_spec(dep["spec"] or "")
            if not version:
                continue
            for adv in advisories:
                if adv["ecosystem"] != dep["ecosystem"] or adv["package"].lower() != dep["name"].lower():
                    continue
                if in_range(version, adv["ranges"]):
                    fixed = next((hi for lo, hi in adv["ranges"] if parse_version(lo) <= parse_version(version) < parse_version(hi)), None)
                    out.append(self._f(ctx, dep, adv["id"], adv["severity"], adv["summary"], exact, fixed,
                                       "sherlock-advisories"))
        return out

    # ---- OSV.dev API ------------------------------------------------------------------
    def _osv_api(self, ctx, deps) -> list[RawFinding]:
        queries, idx = [], []
        for d in deps:
            v = d["version"] or min_version_from_spec(d["spec"] or "")
            if not v:
                continue
            queries.append({"package": {"name": d["name"], "ecosystem": d["ecosystem"]}, "version": v})
            idx.append(d)
        if not queries:
            return []
        req = urllib.request.Request("https://api.osv.dev/v1/querybatch",
                                     data=json.dumps({"queries": queries[:1000]}).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read(20_000_000))
        out = []
        for dep, res in zip(idx, data.get("results", [])):
            for v in (res.get("vulns") or [])[:10]:
                vid = v.get("id")
                summary, sev, fixed = self._osv_details(vid)
                out.append(self._f(ctx, dep, vid, sev, summary, bool(dep["version"]), fixed, "osv.dev"))
        return out

    def _osv_details(self, vid: str) -> tuple[str, str, str | None]:
        try:
            with urllib.request.urlopen(f"https://api.osv.dev/v1/vulns/{vid}", timeout=15) as resp:
                v = json.loads(resp.read(5_000_000))
        except Exception:
            return "Known vulnerability (details unavailable offline).", "medium", None
        sev = str((v.get("database_specific") or {}).get("severity", "MODERATE")).lower()
        sev = {"moderate": "medium"}.get(sev, sev if sev in SEV_ORDER else "medium")
        fixed = None
        for aff in v.get("affected", []):
            for r in aff.get("ranges", []):
                for e in r.get("events", []):
                    if e.get("fixed"):
                        fixed = e["fixed"]
        return (v.get("summary") or v.get("details", "")[:200] or "Known vulnerability."), sev, fixed

    # ---- osv-scanner CLI ---------------------------------------------------------------
    def _osv_scanner(self, ctx) -> list[RawFinding]:
        code, out, err = run_tool(["osv-scanner", "--format", "json", "-r", str(ctx.root)])
        if not out.strip().startswith("{"):
            code, out, err = run_tool(["osv-scanner", "scan", "source", "--format", "json", "-r", str(ctx.root)])
        try:
            data = json.loads(out)
        except ValueError:
            raise ToolError(f"osv-scanner output was not JSON: {err[:200]}")
        deps_by_name = {(d["ecosystem"].lower(), d["name"].lower()): d for d in ctx.dependencies}
        findings = []
        for res in data.get("results", []):
            for pkg in res.get("packages", []):
                p = pkg.get("package", {})
                key = (str(p.get("ecosystem", "")).lower(), str(p.get("name", "")).lower())
                dep = deps_by_name.get(key) or {"name": p.get("name"), "version": p.get("version"),
                                                "spec": p.get("version"), "ecosystem": p.get("ecosystem"),
                                                "manifest": Path(res.get("source", {}).get("path", "")).name}
                dep = {**dep, "version": p.get("version") or dep.get("version")}
                for v in pkg.get("vulnerabilities", [])[:10]:
                    sev = str((v.get("database_specific") or {}).get("severity", "MODERATE")).lower()
                    sev = {"moderate": "medium"}.get(sev, sev if sev in SEV_ORDER else "medium")
                    findings.append(self._f(ctx, dep, v.get("id"), sev, v.get("summary") or "Known vulnerability.",
                                            True, None, "osv-scanner"))
        return findings
