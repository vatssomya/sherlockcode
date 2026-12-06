"""Normalisation, correlation, fingerprinting, prioritisation, persistence."""
from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field

from app import db
from app.findings.taxonomy import (CONFIDENCE_WEIGHT, CONFIDENCES, SEVERITIES, SEVERITY_WEIGHT,
                                   category_name, cwe_for)
from app.scanners.base import RawFinding, ScanContext, Scanner


@dataclass
class MergedFinding:
    primary: RawFinding
    evidence: list[RawFinding] = field(default_factory=list)

    @property
    def tools(self) -> list[str]:
        return sorted({e.tool for e in self.evidence})

    @property
    def rule_ids(self) -> list[str]:
        return sorted({f"{e.tool}:{e.rule_id}" for e in self.evidence})


def run_scanners(ctx: ScanContext, scanners: list[Scanner]) -> tuple[list[RawFinding], dict]:
    """Run each scanner; a failing or missing scanner never aborts the run."""
    raws: list[RawFinding] = []
    status: dict[str, dict] = {}
    for sc in scanners:
        ok, note = sc.available()
        if not ok:
            status[sc.name] = {"label": sc.label, "status": "unavailable", "note": note, "count": 0}
            continue
        t0 = time.time()
        try:
            found = sc.run(ctx)
        except Exception as exc:  # scanner bug or tool failure → mark failed, keep going
            status[sc.name] = {"label": sc.label, "status": "failed", "note": f"{type(exc).__name__}: {exc}"[:300],
                               "count": 0, "seconds": round(time.time() - t0, 2)}
            continue
        raws += found
        st = {"label": sc.label, "status": "ok", "count": len(found), "seconds": round(time.time() - t0, 2),
              "note": note}
        if getattr(sc, "source", None):
            st["note"] = f"source: {sc.source}"
        status[sc.name] = st
    return raws, status


def _norm_line(text: str | None) -> str:
    return re.sub(r"\s+", " ", (text or "").strip())[:200]


def fingerprint(f: RawFinding, line_text: str) -> str:
    key = "|".join([f.category, f.file or "", _norm_line(line_text),
                    str(f.data.get("advisory", "")), str(f.related.get("route", "") if f.category in
                                                         ("access_control", "rate_limiting") else "")])
    return hashlib.sha1(key.encode("utf-8")).hexdigest()[:20]


def _same_issue(a: RawFinding, b: RawFinding) -> bool:
    """Two results describe the same issue when they come from DIFFERENT tools
    (independent corroboration) at the same place — or are exact duplicates."""
    if a.category != b.category or a.file != b.file:
        return False
    if a.tool == b.tool:
        return a.rule_id == b.rule_id and a.line_start == b.line_start and \
            a.data.get("advisory") == b.data.get("advisory")
    if a.category == "vulnerable_dependency":
        return a.data.get("package") == b.data.get("package") and (
            a.rule_id == b.rule_id or a.data.get("advisory") == b.data.get("advisory"))
    if a.category in ("access_control", "rate_limiting") and a.related.get("route") and b.related.get("route"):
        return a.related["route"] == b.related["route"] and a.rule_id == b.rule_id
    if a.line_start is None or b.line_start is None:
        return False
    return abs(a.line_start - b.line_start) <= 2


def _better(a: RawFinding, b: RawFinding) -> RawFinding:
    """Pick the primary: higher severity, then has a trail, then built-in."""
    ka = (SEVERITIES.index(a.severity) if a.severity in SEVERITIES else 9, -len(a.trail), a.tool != "sherlock")
    kb = (SEVERITIES.index(b.severity) if b.severity in SEVERITIES else 9, -len(b.trail), b.tool != "sherlock")
    return a if ka <= kb else b


def correlate(raws: list[RawFinding]) -> list[MergedFinding]:
    merged: list[MergedFinding] = []
    for r in raws:
        if r.severity not in SEVERITIES:
            r.severity = "medium"
        if r.confidence not in CONFIDENCES:
            r.confidence = "medium"
        for m in merged:
            if any(_same_issue(r, e) for e in m.evidence):
                m.evidence.append(r)
                m.primary = _better(m.primary, r)
                break
        else:
            merged.append(MergedFinding(primary=r, evidence=[r]))
    return merged


def confidence_of(m: MergedFinding) -> str:
    best = min((CONFIDENCES.index(e.confidence) for e in m.evidence), default=1)
    if len(m.tools) >= 2 and best > 0:
        best -= 1                     # corroborated by an independent tool
    conf = CONFIDENCES[best]
    if m.primary.is_candidate and conf == "high":
        conf = "medium"               # heuristic candidates never reach "high" without AI/human review
    return conf


def priority(severity: str, confidence: str, exposure: float, test_file: bool) -> float:
    p = SEVERITY_WEIGHT.get(severity, 1) * CONFIDENCE_WEIGHT.get(confidence, 0.5) * exposure
    return round(p * (0.4 if test_file else 1.0), 3)


def exposure_factor(ctx: ScanContext, f: RawFinding) -> tuple[float, str]:
    route = None
    if f.related.get("route"):
        route = next((r for r in ctx.routes if r["id"] == f.related["route"]), None)
    elif f.file and f.line_start:
        route = ctx.route_for(f.file, f.line_start)
    if route is None:
        if f.category == "secrets" and f.data.get("client_side"):
            return 1.35, "shipped to every browser"
        return 1.0, "not inside a request handler"
    if route["auth"] == "public":
        return 1.35, f"reachable without authentication via {route['method']} {route['path']}"
    return 1.15, f"reachable by signed-in users via {route['method']} {route['path']}"


def persist(project_id: int, ctx: ScanContext, merged: list[MergedFinding]) -> int:
    conn = db.get_conn()
    conn.execute("DELETE FROM findings WHERE project_id=?", (project_id,))
    seen_fp = set()
    for m in merged:
        f = m.primary
        line_text = ctx.line(f.file, f.line_start) if f.file and f.line_start else f.title
        fp = fingerprint(f, line_text)
        if fp in seen_fp:
            continue
        seen_fp.add(fp)
        conf = confidence_of(m)
        exp, exp_note = exposure_factor(ctx, f)
        test = bool(f.file and ctx.is_test(f.file))
        related = dict(f.related)
        related["exposure"] = exp_note
        title = f.title if len(f.title) > 3 else category_name(f.category)
        fid = conn.execute(
            "INSERT INTO findings(project_id, title, category, cwe, base_severity, severity, confidence, "
            "source_tools, rule_ids, file, line_start, line_end, snippet, message, fingerprint, trail_json, "
            "related_json, is_candidate, ai_status, priority) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (project_id, title, f.category, f.cwe or cwe_for(f.category), f.severity, f.severity, conf,
             db.dumps(m.tools), db.dumps(m.rule_ids), f.file, f.line_start, f.line_end or f.line_start,
             f.snippet, f.message, fp, db.dumps([s.as_dict() for s in f.trail]), db.dumps(related),
             int(f.is_candidate), "pending", priority(f.severity, conf, exp, test))).lastrowid
        for e in m.evidence:
            conn.execute("INSERT INTO finding_evidence(finding_id, tool, rule_id, message, line, data_json) "
                         "VALUES (?,?,?,?,?,?)",
                         (fid, e.tool, e.rule_id, e.message, e.line_start, db.dumps(e.data)))
    conn.commit()
    return len(seen_fp)
