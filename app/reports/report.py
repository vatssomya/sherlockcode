from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from flask import render_template

from app import __version__, config, db
from app.findings.taxonomy import CATEGORIES, SEVERITIES, SEVERITY_LABEL
from app.readiness.assess import latest_assessment
from app.scanners.base import redact_text
from app.understanding.facts import project_overview
from app.understanding.summaries import get_project_summary


def collect(project_id: int) -> dict:
    ov = project_overview(project_id)
    p = ov["project"]
    findings = [db.row_dict(r, ["source_tools", "rule_ids", "trail_json", "related_json", "ai_json"]) for r in db.query(
        "SELECT * FROM findings WHERE project_id=? ORDER BY priority DESC", (project_id,))]
    for f in findings:
        f["snippet"] = redact_text(f.get("snippet") or "")
        v = db.one("SELECT v.status, p.origin, p.diff FROM validation_results v JOIN patches p ON p.id=v.patch_id "
                   "WHERE p.finding_id=? ORDER BY v.id DESC LIMIT 1", (f["id"],))
        f["validation"] = dict(v) if v else None
    open_f = [f for f in findings if f["status"] == "open" and f["category"] != "prompt_injection"]
    job = db.row_dict(db.one("SELECT * FROM analysis_jobs WHERE project_id=? ORDER BY id DESC LIMIT 1", (project_id,)),
                      ["stages_json", "tools_json", "coverage_json"]) or {}
    routes = [db.row_dict(r, ["params_json"]) for r in db.query("SELECT * FROM routes WHERE project_id=? ORDER BY path",
                                                                 (project_id,))]
    return {
        "project": p, "overview": ov, "inventory": ov["inventory"], "findings": findings, "open": open_f,
        "severity": Counter(f["severity"] for f in open_f), "categories": Counter(f["category"] for f in open_f),
        "files_affected": sorted({f["file"] for f in open_f if f["file"]}),
        "routes": routes, "job": job, "coverage": job.get("coverage_json") or {},
        "tools": job.get("tools_json") or {}, "readiness": latest_assessment(project_id),
        "summary": get_project_summary(project_id), "fixes": [f for f in findings if f["validation"]],
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), "version": __version__,
        "CATEGORIES": CATEGORIES, "SEVERITIES": SEVERITIES, "SEVERITY_LABEL": SEVERITY_LABEL,
    }


def executive_summary(d: dict) -> list[str]:
    sev = d["severity"]
    r = d["readiness"]
    inv = d["inventory"]
    langs = ", ".join(l["language"] for l in (inv.get("languages", {}).get("value") or [])[:3])
    fw = ", ".join((inv.get("frameworks") or {}).get("value") or []) or "no recognised framework"
    paras = [
        f"{d['project']['name']} is a {(d['project'].get('profile_json') or {}).get('app_kind', 'software project')} "
        f"written mainly in {langs or 'unknown languages'} using {fw}. Sherlock Code analysed "
        f"{d['coverage'].get('analyzed', '?')} of {d['coverage'].get('discovered', '?')} files without running the code.",
        f"The investigation found {len(d['open'])} open security findings: {sev.get('critical', 0)} critical, "
        f"{sev.get('high', 0)} high, {sev.get('medium', 0)} medium and {sev.get('low', 0)} low. "
        + (f"The most urgent is “{d['open'][0]['title']}” in {d['open'][0]['file']}." if d["open"] else
           "No open findings were reported by the scanners that ran."),
    ]
    if r:
        paras.append(f"Estimated deployment readiness is {r['overall']:.0f}% ({r['label']})."
                     + (f" {r['cap_reason']}" if r.get("cap_reason") else "")
                     + " This estimate is based on static evidence and is not a certification.")
    fixed = [f for f in d["fixes"] if f["validation"]["status"].startswith("Fixed")]
    if d["fixes"]:
        paras.append(f"{len(d['fixes'])} findings have generated patches; {len(fixed)} passed validation "
                     f"(re-scan, syntax check and regression scan) on a disposable copy of the code.")
    return paras


def to_sarif(d: dict) -> dict:
    rules, results = {}, []
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    for f in d["findings"]:
        rid = f"sherlock/{f['category']}"
        rules.setdefault(rid, {
            "id": rid, "name": CATEGORIES.get(f["category"], {}).get("name", f["category"]),
            "shortDescription": {"text": CATEGORIES.get(f["category"], {}).get("name", f["category"])},
            "help": {"text": CATEGORIES.get(f["category"], {}).get("hint", "")},
            "properties": {"tags": ["security", f.get("cwe") or ""]}})
        res = {"ruleId": rid, "level": level.get(f["severity"], "warning"),
               "message": {"text": f"{f['title']}: {f['message']}"},
               "properties": {"severity": f["severity"], "confidence": f["confidence"], "cwe": f["cwe"],
                              "tools": f["source_tools"], "aiVerdict": f.get("ai_verdict"), "status": f["status"]},
               "partialFingerprints": {"sherlock/v1": f["fingerprint"]}}
        if f["file"]:
            res["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": f["file"]},
                                                      "region": {"startLine": f["line_start"] or 1,
                                                                 "endLine": f["line_end"] or f["line_start"] or 1}}}]
        results.append(res)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "Sherlock Code", "version": d["version"],
                                          "informationUri": "https://github.com/", "rules": list(rules.values())}},
                      "results": results}]}


def to_json(d: dict) -> dict:
    r = d["readiness"]
    return {
        "tool": {"name": "Sherlock Code", "version": d["version"]}, "generated": d["generated"],
        "project": {k: d["project"].get(k) for k in ("id", "name", "source_type", "source_ref", "commit_sha", "license")},
        "coverage": d["coverage"], "inventory": d["inventory"], "executive_summary": executive_summary(d),
        "findings": [{k: f.get(k) for k in ("id", "title", "category", "cwe", "base_severity", "severity", "confidence",
                                            "source_tools", "file", "line_start", "line_end", "message", "ai_verdict",
                                            "ai_json", "status", "fix_status", "trail_json")} for f in d["findings"]],
        "attack_surface": [{k: x.get(k) for k in ("method", "path", "handler", "file", "line", "auth", "authz",
                                                  "rate_limit")} for x in d["routes"]],
        "readiness": None if not r else {
            "overall": r["overall"], "raw": r["raw_overall"], "label": r["label"], "cap_reason": r["cap_reason"],
            "categories": [{k: c[k] for k in ("key", "name", "applicability", "score", "weight", "reason")} | {
                "evidence": c["evidence"]} for c in r["categories"]],
            "blockers": r["blockers_json"], "roadmap": r["roadmap_json"], "features": r["features_json"],
            "limitations": r["limitations_json"]},
    }


def generate(project_id: int) -> dict:
    d = collect(project_id)
    d["exec_summary"] = executive_summary(d)
    out_dir = config.settings.reports_dir / str(project_id)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    paths = {}
    html = render_template("report.html", **d)
    paths["html"] = out_dir / f"case-report-{stamp}.html"
    paths["html"].write_text(html, encoding="utf-8")
    paths["json"] = out_dir / f"case-report-{stamp}.json"
    paths["json"].write_text(json.dumps(to_json(d), indent=2, default=str), encoding="utf-8")
    paths["sarif"] = out_dir / f"case-report-{stamp}.sarif"
    paths["sarif"].write_text(json.dumps(to_sarif(d), indent=2, default=str), encoding="utf-8")
    ids = {}
    for kind, p in paths.items():
        ids[kind] = db.insert("reports", {"project_id": project_id, "kind": kind, "path": str(p)})
    return {"ids": ids, "paths": {k: str(v) for k, v in paths.items()}}


def report_path(report_id: int, project_id: int) -> Path | None:
    r = db.one("SELECT path FROM reports WHERE id=? AND project_id=?", (report_id, project_id))
    if not r:
        return None
    p = Path(r["path"]).resolve()
    base = config.settings.reports_dir.resolve()
    return p if base in p.parents and p.is_file() else None
