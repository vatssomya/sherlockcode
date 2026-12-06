"""Follow the Trail: deterministic request flows (route → handler → callees
→ data access), annotated with findings on the path."""
from __future__ import annotations

from app import db
from app.indexer.common import DB_CALL_RE
from app.ingest.workspace import read_text, src_dir


def _symbol(project_id: int, path: str, qualname: str) -> dict | None:
    return db.row_dict(db.one(
        "SELECT s.*, f.path FROM symbols s JOIN files f ON f.id=s.file_id WHERE s.project_id=? AND f.path=? "
        "AND s.qualname=?", (project_id, path, qualname)))


def _code(project_id: int, path: str, a: int, b: int) -> list[str]:
    try:
        lines = read_text(src_dir(project_id), path).splitlines()
    except (OSError, ValueError):
        return []
    return lines[max(0, a - 1):min(len(lines), b)]


def route_trail(project_id: int, route_id: int, max_depth: int = 3) -> dict | None:
    route = db.row_dict(db.one("SELECT * FROM routes WHERE id=? AND project_id=?", (route_id, project_id)),
                        ["params_json"])
    if not route:
        return None
    findings = [dict(r) for r in db.query(
        "SELECT id, title, severity, category, file, line_start FROM findings WHERE project_id=? "
        "AND status='open'", (project_id,))]
    visited = set()

    def node_for(path: str, qualname: str, depth: int, via_line: int | None = None) -> dict:
        sym = _symbol(project_id, path, qualname)
        node = {"file": path, "symbol": qualname, "via_line": via_line, "children": [], "db": [], "findings": []}
        if not sym:
            node["line_start"] = route["line"] if path == route["file"] else None
            return node
        node.update(line_start=sym["line_start"], line_end=sym["line_end"], signature=sym["signature"])
        lines = _code(project_id, path, sym["line_start"], sym["line_end"])
        for i, l in enumerate(lines):
            if DB_CALL_RE.search(l):
                node["db"].append({"line": sym["line_start"] + i, "code": l.strip()[:160]})
        node["findings"] = [f for f in findings if f["file"] == path and
                            sym["line_start"] <= (f["line_start"] or 0) <= sym["line_end"]]
        key = (path, qualname)
        if key in visited or depth >= max_depth:
            return node
        visited.add(key)
        for r in db.query("SELECT DISTINCT dst_file, dst_symbol, MIN(line) AS line FROM relationships "
                          "WHERE project_id=? AND kind='call' AND src_file=? AND src_symbol=? "
                          "GROUP BY dst_file, dst_symbol ORDER BY line LIMIT 12", (project_id, path, qualname)):
            node["children"].append(node_for(r["dst_file"], r["dst_symbol"], depth + 1, r["line"]))
        return node

    root = node_for(route["file"], route["handler"], 0)
    return {"route": route, "tree": root}


def trail_text(trail: dict) -> str:
    r = trail["route"]
    lines = [f"{r['method']} {r['path']} → handler {r['handler']} ({r['file']}:{r['line']}); "
             f"auth: {r['auth']}; authorization: {r['authz']}; rate limit: {r['rate_limit']}"]

    def walk(n, depth):
        pad = "  " * depth
        loc = f"{n['file']}:{n.get('line_start') or '?'}"
        lines.append(f"{pad}- {n['symbol']} ({loc})" + (f" called at line {n['via_line']}" if n.get("via_line") else ""))
        for d in n["db"][:4]:
            lines.append(f"{pad}  · data access at {n['file']}:{d['line']}: {d['code']}")
        for f in n["findings"][:4]:
            lines.append(f"{pad}  ! finding #{f['id']} [{f['severity']}] {f['title']}")
        for c in n["children"]:
            walk(c, depth + 1)

    walk(trail["tree"], 0)
    return "\n".join(lines)


def find_routes(project_id: int, text: str) -> list[dict]:
    """Routes relevant to a question like 'how does login work?'."""
    words = [w for w in text.lower().replace("/", " ").replace("-", " ").split() if len(w) > 2]
    rows = [dict(r) for r in db.query("SELECT * FROM routes WHERE project_id=?", (project_id,))]
    scored = []
    for r in rows:
        hay = f"{r['path']} {r['handler']}".lower()
        score = sum(1 for w in words if w.rstrip("s") in hay)
        stems = {"login": ("login", "signin", "auth"), "log": ("login",), "register": ("register", "signup"),
                 "order": ("order",), "sign": ("signin", "signup", "login")}
        for w in words:
            for stem in stems.get(w, ()):
                if stem in hay:
                    score += 1
        if score:
            scored.append((score, r))
    scored.sort(key=lambda x: (-x[0], x[1]["path"]))
    return [r for _, r in scored[:3]]
