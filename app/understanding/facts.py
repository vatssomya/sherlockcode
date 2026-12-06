"""Deterministic facts about files and the project, derived only from the
index. These are always available (no LLM) and are what AI explanations
are grounded on."""
from __future__ import annotations

from collections import Counter

from app import db
from app.findings.taxonomy import SEVERITIES


def project_row(project_id: int) -> dict | None:
    return db.row_dict(db.one("SELECT * FROM projects WHERE id=?", (project_id,)),
                       ["inventory_json", "profile_json"])


def file_row(project_id: int, path: str) -> dict | None:
    return db.row_dict(db.one("SELECT * FROM files WHERE project_id=? AND path=?", (project_id, path)))


def file_facts(project_id: int, path: str) -> dict:
    f = file_row(project_id, path)
    if not f:
        return {}
    symbols = [dict(r) for r in db.query(
        "SELECT name, qualname, kind, line_start, line_end, signature, doc FROM symbols "
        "WHERE project_id=? AND file_id=? ORDER BY line_start", (project_id, f["id"]))]
    imports = sorted({r["dst_file"] for r in db.query(
        "SELECT dst_file FROM relationships WHERE project_id=? AND src_file=? AND kind='import'", (project_id, path))})
    external = sorted({r["dst_name"] for r in db.query(
        "SELECT dst_name FROM relationships WHERE project_id=? AND src_file=? AND kind='external'", (project_id, path))})
    used_by = sorted({r["src_file"] for r in db.query(
        "SELECT src_file FROM relationships WHERE project_id=? AND dst_file=? AND kind IN ('import','call') "
        "AND src_file != ?", (project_id, path, path))})
    calls_out = [dict(r) for r in db.query(
        "SELECT DISTINCT src_symbol, dst_file, dst_symbol FROM relationships WHERE project_id=? AND src_file=? "
        "AND kind='call' AND dst_file != ? LIMIT 60", (project_id, path, path))]
    called_by = [dict(r) for r in db.query(
        "SELECT DISTINCT src_file, src_symbol, dst_symbol, line FROM relationships WHERE project_id=? AND dst_file=? "
        "AND kind='call' AND src_file != ? LIMIT 60", (project_id, path, path))]
    routes = [db.row_dict(r, ["params_json"]) for r in db.query(
        "SELECT id, method, path, handler, line, auth, authz, rate_limit, params_json FROM routes "
        "WHERE project_id=? AND file=? ORDER BY line", (project_id, path))]
    findings = [dict(r) for r in db.query(
        "SELECT id, title, category, severity, line_start, status FROM findings WHERE project_id=? AND file=? "
        "ORDER BY priority DESC", (project_id, path))]
    return {"file": f, "symbols": symbols, "imports": imports, "external": external, "used_by": used_by,
            "calls_out": calls_out, "called_by": called_by, "routes": routes, "findings": findings}


def facts_text(facts: dict) -> str:
    """Compact, LLM-friendly rendering of file facts."""
    if not facts:
        return ""
    f = facts["file"]
    lines = [f"file: {f['path']} ({f['language']}, role: {f['role']}, {f['loc']} lines)"]
    if facts["symbols"]:
        lines.append("symbols: " + "; ".join(f"{s['kind']} {s['qualname']} (L{s['line_start']}-{s['line_end']})"
                                              for s in facts["symbols"][:40]))
    if facts["imports"]:
        lines.append("imports project files: " + ", ".join(facts["imports"]))
    if facts["external"]:
        lines.append("external packages: " + ", ".join(facts["external"][:25]))
    if facts["used_by"]:
        lines.append("used by: " + ", ".join(facts["used_by"][:25]))
    if facts["routes"]:
        lines.append("routes: " + "; ".join(f"{r['method']} {r['path']} -> {r['handler']} (auth {r['auth']})"
                                             for r in facts["routes"]))
    if facts["findings"]:
        lines.append("security findings: " + "; ".join(f"[{x['severity']}] {x['title']} (L{x['line_start']})"
                                                        for x in facts["findings"][:10]))
    return "\n".join(lines)


def project_overview(project_id: int) -> dict:
    p = project_row(project_id)
    inv = (p or {}).get("inventory_json") or {}
    files = db.query("SELECT role, language, COUNT(*) n, SUM(loc) loc FROM files WHERE project_id=? AND analyzed=1 "
                     "GROUP BY role, language", (project_id,))
    roles = Counter()
    for r in files:
        roles[r["role"] or "other"] += r["n"]
    sev = Counter(r["severity"] for r in db.query(
        "SELECT severity FROM findings WHERE project_id=? AND status='open' AND category!='prompt_injection'",
        (project_id,)))
    top_dirs = Counter()
    for r in db.query("SELECT path FROM files WHERE project_id=? AND analyzed=1", (project_id,)):
        parts = r["path"].split("/")
        top_dirs[parts[0] + ("/" if len(parts) > 1 else "")] += 1
    modules = [dict(r) for r in db.query(
        "SELECT f.path, f.role, f.loc, (SELECT COUNT(*) FROM relationships r WHERE r.project_id=f.project_id "
        "AND r.dst_file=f.path) AS inbound FROM files f WHERE f.project_id=? AND f.analyzed=1 "
        "AND f.language IN ('Python','JavaScript','TypeScript') ORDER BY inbound DESC, f.loc DESC LIMIT 12",
        (project_id,))]
    externals = Counter(r["dst_name"] for r in db.query(
        "SELECT dst_name FROM relationships WHERE project_id=? AND kind='external'", (project_id,)))
    return {
        "project": p, "inventory": inv, "roles": dict(roles), "severity": {s: sev.get(s, 0) for s in SEVERITIES},
        "top_dirs": top_dirs.most_common(12), "key_modules": modules,
        "external_packages": [n for n, _ in externals.most_common(20)],
    }


def overview_text(ov: dict) -> str:
    inv = ov["inventory"]

    def v(key):
        item = inv.get(key) or {}
        return item.get("value") if item.get("status") == "detected" else item.get("status", "unknown")

    langs = ", ".join(f"{l['language']} ({l['files']})" for l in (inv.get("languages", {}).get("value") or [])[:6])
    routes = db.query("SELECT method, path, auth FROM routes WHERE project_id=? LIMIT 40", (ov["project"]["id"],))
    lines = [
        f"project: {ov['project']['name']}",
        f"application type (detected): {(ov['project'].get('profile_json') or {}).get('app_kind', 'unknown')}",
        f"languages: {langs}",
        f"frameworks: {v('frameworks')}", f"database: {v('database_usage')}",
        f"entry points: {v('entry_points')}", f"external services: {v('external_services')}",
        f"top-level structure: {', '.join(f'{d} ({n} files)' for d, n in ov['top_dirs'])}",
        "most-referenced modules: " + ", ".join(f"{m['path']} [{m['role']}]" for m in ov["key_modules"]),
        "routes: " + "; ".join(f"{r['method']} {r['path']} (auth {r['auth']})" for r in routes),
        "external packages imported: " + ", ".join(ov["external_packages"]),
    ]
    return "\n".join(lines)
