"""Context retrieval and packing for LLM tasks.

No vector database: developers ask about *named* things (files, functions,
routes, findings), so a structural index + SQLite FTS5 (BM25) answers most
questions. Retrieval order:
  1. page context (current finding / file / route)
  2. explicit mentions in the question (file names, symbols, routes)
  3. FTS5 keyword search over function-level chunks
  4. one hop of graph expansion (callers / callees)
  5. related findings and cached summaries
Blocks are added in priority order until the character budget is spent.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from app import config, db
from app.ingest.workspace import read_text, src_dir
from app.llm.guard import DataBlock
from app.understanding.facts import facts_text, file_facts, overview_text, project_overview

STOPWORDS = set("""a an the is are was were be been of to in on for and or not with this that it its how what
when where which who why does do did can could should would will i me my we our you your there here from by as at
into about explain show tell find give list all any some file files code project app application work works
happen happens please""".split())


@dataclass
class Pack:
    blocks: list[DataBlock] = field(default_factory=list)
    used: int = 0
    budget: int = 14000
    sources: list[dict] = field(default_factory=list)   # what was retrieved (shown in UI)

    def add(self, block: DataBlock, source: dict | None = None, required: bool = False) -> bool:
        size = len(block.content) + 80
        if not required and self.used + size > self.budget:
            room = self.budget - self.used - 80
            if room < 400:
                return False
            block.content = block.content[:room] + "\n[... truncated ...]"
            size = len(block.content) + 80
        self.blocks.append(block)
        self.used += size
        if source:
            self.sources.append(source)
        return True


def file_lines(project_id: int, path: str, start: int, end: int) -> str:
    try:
        lines = read_text(src_dir(project_id), path).splitlines()
    except (OSError, ValueError):
        return ""
    start, end = max(1, start), min(len(lines), end)
    return "\n".join(f"{i:>4}| {lines[i - 1]}" for i in range(start, end + 1))


def symbol_code(project_id: int, path: str, qualname: str, max_lines: int = 80) -> tuple[str, int, int] | None:
    r = db.one("SELECT s.line_start, s.line_end FROM symbols s JOIN files f ON f.id=s.file_id "
               "WHERE s.project_id=? AND f.path=? AND s.qualname=?", (project_id, path, qualname))
    if not r:
        return None
    end = min(r["line_end"], r["line_start"] + max_lines)
    return file_lines(project_id, path, r["line_start"], end), r["line_start"], end


def fts_search(project_id: int, query: str, limit: int = 8) -> list[dict]:
    terms = [t for t in re.findall(r"[A-Za-z_][A-Za-z0-9_]{1,40}", query.lower()) if t not in STOPWORDS]
    if not terms:
        return []
    expr = " OR ".join(f'"{t}"' for t in dict.fromkeys(terms))
    try:
        rows = db.query(
            "SELECT c.id, c.file, c.symbol, c.line_start, c.line_end, bm25(chunks_fts) AS score "
            "FROM chunks_fts JOIN chunks c ON c.id = chunks_fts.rowid "
            "WHERE chunks_fts MATCH ? AND c.project_id = ? ORDER BY score LIMIT ?",
            (expr, project_id, limit))
    except Exception:
        return []
    return [dict(r) for r in rows]


def mentioned_files(project_id: int, text: str) -> list[str]:
    paths = [r["path"] for r in db.query("SELECT path FROM files WHERE project_id=? AND analyzed=1", (project_id,))]
    low = text.lower()
    hits = []
    for p in paths:
        name = p.rsplit("/", 1)[-1].lower()
        if p.lower() in low or (len(name) > 3 and re.search(rf"(?<![\w/]){re.escape(name)}(?!\w)", low)):
            hits.append(p)
    return sorted(set(hits), key=lambda p: (-len(p), p))[:4]


def mentioned_symbols(project_id: int, text: str) -> list[dict]:
    words = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", text))
    if not words:
        return []
    out = []
    for w in list(words)[:40]:
        for r in db.query("SELECT s.name, s.qualname, s.kind, f.path FROM symbols s JOIN files f ON f.id=s.file_id "
                          "WHERE s.project_id=? AND s.name=? LIMIT 3", (project_id, w)):
            out.append(dict(r))
    return out[:6]


def finding_blocks(project_id: int, finding: dict, pack: Pack) -> None:
    f = finding
    head = (f"Finding #{f['id']}: {f['title']}\ncategory: {f['category']} ({f['cwe']})\n"
            f"deterministic severity: {f['base_severity']} · confidence: {f['confidence']}\n"
            f"location: {f['file']}:{f['line_start']}\nscanner message: {f['message']}\n"
            f"exposure: {(db.loads(f.get('related_json'), {}) or {}).get('exposure', 'unknown')}")
    ev = db.query("SELECT tool, rule_id, message FROM finding_evidence WHERE finding_id=?", (f["id"],))
    head += "\nevidence: " + "; ".join(f"{e['tool']}:{e['rule_id']}" for e in ev)
    trail = db.loads(f.get("trail_json"), []) or []
    if trail:
        head += "\ndata-flow trail (deterministic):\n" + "\n".join(
            f"  - [{t['kind']}] {t['file']}:{t['line']} {t['label']} :: {t['code'][:140]}" for t in trail)
    pack.add(DataBlock("finding", head), required=True)
    if f["file"] and f["line_start"]:
        pack.add(DataBlock("code", file_lines(project_id, f["file"], f["line_start"] - 25, f["line_start"] + 25),
                           f["file"], f"{max(1, f['line_start'] - 25)}-{f['line_start'] + 25}"),
                 {"type": "file", "path": f["file"], "line": f["line_start"]}, required=True)
    seen = {(f["file"], f["line_start"])}
    for t in trail:
        if (t["file"], t["line"]) in seen or abs(t["line"] - (f["line_start"] or 0)) < 20 and t["file"] == f["file"]:
            continue
        seen.add((t["file"], t["line"]))
        pack.add(DataBlock("code", file_lines(project_id, t["file"], t["line"] - 8, t["line"] + 8), t["file"],
                           f"{max(1, t['line'] - 8)}-{t['line'] + 8}"), {"type": "file", "path": t["file"], "line": t["line"]})
    rel = db.loads(f.get("related_json"), {}) or {}
    if rel.get("route"):
        r = db.one("SELECT * FROM routes WHERE id=?", (rel["route"],))
        if r:
            pack.add(DataBlock("facts", f"route: {r['method']} {r['path']} handler {r['handler']} in {r['file']}\n"
                                        f"authentication: {r['auth']} ({r['auth_evidence']})\n"
                                        f"authorization: {r['authz']} ({r['authz_evidence']})\n"
                                        f"rate limit: {r['rate_limit']}"))
    # handler / helpers one hop away
    sym = db.one("SELECT s.qualname FROM symbols s JOIN files fl ON fl.id=s.file_id WHERE s.project_id=? "
                 "AND fl.path=? AND s.line_start<=? AND s.line_end>=? AND s.kind!='class' "
                 "ORDER BY s.line_start DESC LIMIT 1", (project_id, f["file"], f["line_start"] or 0, f["line_start"] or 0))
    if sym:
        for r in db.query("SELECT DISTINCT dst_file, dst_symbol FROM relationships WHERE project_id=? AND kind='call' "
                          "AND src_file=? AND src_symbol=? LIMIT 4", (project_id, f["file"], sym["qualname"])):
            code = symbol_code(project_id, r["dst_file"], r["dst_symbol"], 40)
            if code:
                pack.add(DataBlock("code", code[0], r["dst_file"], f"{code[1]}-{code[2]}"),
                         {"type": "symbol", "path": r["dst_file"], "name": r["dst_symbol"]})
        for r in db.query("SELECT DISTINCT src_file, src_symbol, line FROM relationships WHERE project_id=? "
                          "AND kind='call' AND dst_file=? AND dst_symbol=? LIMIT 3",
                          (project_id, f["file"], sym["qualname"])):
            if r["src_symbol"] and r["src_symbol"] != "<module>":
                code = symbol_code(project_id, r["src_file"], r["src_symbol"], 30)
                if code:
                    pack.add(DataBlock("code", code[0], r["src_file"], f"{code[1]}-{code[2]}"),
                             {"type": "symbol", "path": r["src_file"], "name": r["src_symbol"]})


def file_blocks(project_id: int, path: str, pack: Pack, full: bool = True) -> None:
    facts = file_facts(project_id, path)
    if not facts:
        return
    pack.add(DataBlock("facts", facts_text(facts), path), {"type": "file", "path": path}, required=True)
    loc = facts["file"]["loc"] or 0
    if full:
        pack.add(DataBlock("code", file_lines(project_id, path, 1, min(loc, 400)), path, f"1-{min(loc, 400)}"))


def question_pack(project_id: int, question: str, page: dict | None = None, budget: int | None = None) -> Pack:
    pack = Pack(budget=budget or config.settings.context_budget_chars)
    page = page or {}
    # project overview is always useful and small
    ov = project_overview(project_id)
    pack.add(DataBlock("facts", overview_text(ov)[:2500]), {"type": "project"})
    if page.get("finding_id"):
        f = db.row_dict(db.one("SELECT * FROM findings WHERE id=? AND project_id=?", (page["finding_id"], project_id)))
        if f:
            finding_blocks(project_id, f, pack)
    if page.get("file"):
        file_blocks(project_id, page["file"], pack)
    for path in mentioned_files(project_id, question):
        if path != page.get("file"):
            file_blocks(project_id, path, pack, full=True)
    for s in mentioned_symbols(project_id, question):
        code = symbol_code(project_id, s["path"], s["qualname"], 60)
        if code:
            pack.add(DataBlock("code", code[0], s["path"], f"{code[1]}-{code[2]}"),
                     {"type": "symbol", "path": s["path"], "name": s["qualname"]})
    for hit in fts_search(project_id, question, 8):
        pack.add(DataBlock("code", file_lines(project_id, hit["file"], hit["line_start"], hit["line_end"]),
                           hit["file"], f"{hit['line_start']}-{hit['line_end']}"),
                 {"type": "search", "path": hit["file"], "line": hit["line_start"], "symbol": hit["symbol"]})
    return pack
