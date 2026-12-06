"""Case Map: an architecture graph built ONLY from extracted relationships.

Nodes are files (grouped into layers by role) plus synthetic nodes for the
database and external packages. Edges come from imports, resolved calls,
frontend→route HTTP links (fetch/axios/form actions matched against the
route table) and DB access detected in code. Nothing is invented by an LLM.
"""
from __future__ import annotations

import re
import sys
from collections import Counter

from app import db
from app.indexer.common import DB_CALL_RE
from app.ingest.workspace import read_text, src_dir

LAYERS = [
    ("frontend", "Frontend"), ("route", "Routes / API"), ("auth", "Authentication"),
    ("service", "Services & modules"), ("model", "Models"), ("db", "Data access"),
    ("store", "Database & external services"),
]
ROLE_LAYER = {"frontend": "frontend", "template": "frontend", "route": "route", "auth": "auth",
              "service": "service", "module": "service", "model": "model", "db": "db"}
STDLIB = set(getattr(sys, "stdlib_module_names", ())) | {"os", "sys", "re", "json", "time", "typing"}
NOTABLE_EXTERNAL = re.compile(
    r"^(requests|httpx|axios|stripe|boto3|openai|anthropic|twilio|sendgrid|@sendgrid/.*|nodemailer|smtplib|"
    r"firebase.*|@supabase/.*|supabase|redis|ioredis|pymongo|mongoose|psycopg2?|mysql.*|pg|sqlite3|"
    r"better-sqlite3|sqlalchemy|flask_sqlalchemy|prisma|@prisma/client|sequelize|knex|jsonwebtoken|jwt|"
    r"bcrypt|passport.*|google.*|@google-cloud/.*|socket\.io|celery|kafka.*)$", re.I)
DB_PACKAGES = re.compile(r"^(sqlite3|better-sqlite3|psycopg2?|pg|mysql.*|pymongo|mongoose|sqlalchemy|"
                         r"flask_sqlalchemy|prisma|@prisma/client|sequelize|knex|redis|ioredis)$", re.I)
URL_RE = re.compile(r"""(?:fetch|axios\.(?:get|post|put|patch|delete)|axios|\$\.(?:get|post|ajax))\(\s*[`'"]([^`'"?#]+)""")
FORM_RE = re.compile(r"""<form[^>]*action\s*=\s*["']([^"'?#]+)""", re.I)


def _route_regex(path: str) -> re.Pattern:
    p = re.sub(r"<(?:[a-z_]+:)?[A-Za-z_]\w*>|\{[A-Za-z_]\w*(?::[^}]*)?\}|:[A-Za-z_]\w*", "§", path.rstrip("/"))
    p = re.escape(p).replace("§", r"[^/]+")
    return re.compile(rf"^{p}/?$")


def build_graph(project_id: int) -> dict:
    files = [dict(r) for r in db.query(
        "SELECT path, role, language, loc FROM files WHERE project_id=? AND analyzed=1 AND "
        "(language IN ('Python','JavaScript','TypeScript') OR role IN ('template','frontend'))", (project_id,))]
    files = [f for f in files if f["role"] not in ("test", "doc", "manifest", "deploy", "config")]
    by_path = {f["path"]: f for f in files}
    findings = Counter()
    worst: dict[str, str] = {}
    order = ["critical", "high", "medium", "low", "info"]
    for r in db.query("SELECT file, severity FROM findings WHERE project_id=? AND status='open' "
                      "AND category!='prompt_injection'", (project_id,)):
        findings[r["file"]] += 1
        if r["file"] not in worst or order.index(r["severity"]) < order.index(worst[r["file"]]):
            worst[r["file"]] = r["severity"]
    route_counts = Counter(r["file"] for r in db.query("SELECT file FROM routes WHERE project_id=?", (project_id,)))

    nodes, edges = [], Counter()
    for f in files:
        nodes.append({"id": f["path"], "label": f["path"].rsplit("/", 1)[-1], "path": f["path"],
                      "layer": ROLE_LAYER.get(f["role"], "service"), "role": f["role"], "language": f["language"],
                      "loc": f["loc"], "findings": findings.get(f["path"], 0), "worst": worst.get(f["path"]),
                      "routes": route_counts.get(f["path"], 0), "kind": "file"})
    for r in db.query("SELECT kind, src_file, dst_file, dst_name FROM relationships WHERE project_id=? "
                      "AND kind IN ('import','call')", (project_id,)):
        if r["src_file"] in by_path and r["dst_file"] in by_path and r["src_file"] != r["dst_file"]:
            edges[(r["src_file"], r["dst_file"], "import" if r["kind"] == "import" else "call")] += 1

    # external packages & database
    ext_nodes: dict[str, dict] = {}
    for r in db.query("SELECT src_file, dst_name FROM relationships WHERE project_id=? AND kind='external'",
                      (project_id,)):
        name = r["dst_name"] or ""
        if r["src_file"] not in by_path or name in STDLIB or not NOTABLE_EXTERNAL.match(name):
            continue
        is_db = bool(DB_PACKAGES.match(name))
        nid = "db:database" if is_db else f"ext:{name}"
        if nid not in ext_nodes:
            ext_nodes[nid] = {"id": nid, "label": "Database" if is_db else name, "layer": "store",
                              "kind": "database" if is_db else "external", "packages": set()}
        ext_nodes[nid]["packages"].add(name)
        edges[(r["src_file"], nid, "uses")] += 1
    root = src_dir(project_id)
    for f in files:
        if f["language"] in ("Python", "JavaScript", "TypeScript") and f["role"] in ("route", "db", "model", "service", "module", "auth"):
            try:
                text = read_text(root, f["path"])
            except (OSError, ValueError):
                continue
            if DB_CALL_RE.search(text) and any(k[0] == f["path"] and k[1] == "db:database" for k in edges) is False:
                if "db:database" in ext_nodes and f["role"] in ("db", "model"):
                    edges[(f["path"], "db:database", "uses")] += 1

    # frontend → route links (HTTP)
    routes = [dict(r) for r in db.query("SELECT method, path, file FROM routes WHERE project_id=?", (project_id,))]
    compiled = [(_route_regex(r["path"]), r) for r in routes]
    for f in files:
        if f["role"] not in ("frontend", "template"):
            continue
        try:
            text = read_text(root, f["path"])
        except (OSError, ValueError):
            continue
        urls = URL_RE.findall(text) + FORM_RE.findall(text)
        for u in urls:
            u = u.split("${")[0].rstrip("/") or "/"
            for rx, r in compiled:
                if rx.match(u) or (u != "/" and rx.pattern.startswith("^" + re.escape(u))):
                    if r["file"] in by_path:
                        edges[(f["path"], r["file"], "http")] += 1
                    break

    for n in ext_nodes.values():
        n["packages"] = sorted(n["packages"])
        nodes.append(n)
    edge_list = [{"source": s, "target": t, "kind": k, "weight": w} for (s, t, k), w in edges.items()]
    used = {e["source"] for e in edge_list} | {e["target"] for e in edge_list}
    for n in nodes:
        n["connected"] = n["id"] in used
    return {"nodes": nodes, "edges": edge_list, "layers": [{"key": k, "label": l} for k, l in LAYERS],
            "stats": {"files": len(files), "edges": len(edge_list), "external": len(ext_nodes)}}
