"""Repository-aware assistant — the first agentic component.

For each turn it decides what to do (route the question), chooses what to
retrieve, and either answers deterministically from the index (dependency
and findings questions — instant and exact) or asks the local LLM with
packed context, then verifies every `path:line` citation against the index.
It never changes evidence; fixes are offered as buttons the user clicks.
"""
from __future__ import annotations

import re

from app import config, db
from app.context.retrieval import (Pack, finding_blocks, file_lines, fts_search, mentioned_files,
                                   mentioned_symbols, question_pack)
from app.findings.taxonomy import CATEGORIES, SEVERITY_LABEL
from app.llm.guard import DataBlock, PromptBuilder
from app.llm.registry import get_provider
from app.llm.service import run_task
from app.understanding.flows import find_routes, route_trail, trail_text

ANSWER_RULES = """Answer the developer's question about THIS repository using only the data blocks.
- Cite code locations as `path:line` or `path:start-end` (paths exactly as shown in the data).
- If the data does not contain the answer, say what is missing instead of guessing.
- Security claims must point to evidence (a finding or code). Never claim the project is secure.
- Be concise: at most ~250 words, markdown, short paragraphs or bullets."""

CITATION_RE = re.compile(r"`?((?:[\w.-]+/)*[\w.-]+\.[A-Za-z0-9]{1,6}):(\d+)(?:-(\d+))?`?")

CATEGORY_WORDS = {
    "sqli": r"sql|injection|query", "secrets": r"secret|key|token|credential|password|env",
    "weak_credentials": r"password|credential|default|admin", "access_control": r"idor|access|authori[sz]|permission|admin|ownership",
    "rate_limiting": r"rate|brute|limit", "info_exposure": r"error|stack|exception|leak|exposure",
    "weak_crypto": r"crypto|hash|md5|sha1|random|encrypt", "insecure_config": r"debug|config|cors|tls",
    "vulnerable_dependency": r"dependenc|package|library|cve|outdated|version",
}
AUTH_CATEGORIES = {"weak_credentials", "access_control", "rate_limiting", "secrets"}


def classify(q: str, page: dict) -> str:
    l = q.lower()
    if re.search(r"(depend(s|ent)?\s+on|who uses|what uses|used by|where is .* (used|called)|which files (import|use)|callers? of|imports?\s+\w+\.py)", l):
        return "depends"
    if re.search(r"did (the|my|this) fix|fix (work|solve)|resolved\?|is it fixed|validation", l):
        return "fix_status"
    if re.search(r"(generate|write|create|make|suggest)\s+(a\s+)?(fix|patch)|how (do|can|should) i fix|fix (this|it)", l):
        return "fix"
    if re.search(r"deploy|production|ready|readiness|go live|launch", l):
        return "readiness"
    if re.search(r"similar (issue|vuln|finding|problem)s?|elsewhere|other places", l):
        return "similar"
    if re.search(r"show (me )?(the )?(vulnerable|affected|bad) code|where is the (bug|vuln)", l):
        return "show_code"
    if re.search(r"(vulnerab|security issue|issues|findings?|risks?|is (my|the|this) (code|project|app) secure|"
                 r"fix first|most important|prioriti|top (risk|issue))", l) and not re.search(r"\bwhy\b", l):
        return "findings"
    if re.search(r"(how does|how do|what happens|walk me through|follow|flow|trace|request.*(reach|go)|reach the database)", l):
        return "flow"
    if re.search(r"(explain|summari[sz]e|overview|describe|what is) (this|the|entire|whole) (project|app|application|codebase|repo)|"
                 r"architecture|tech(nology)? stack|how are (the )?components", l):
        return "project"
    if mentioned_files_hint(l) and re.search(r"explain|what does|purpose|describe|summari", l):
        return "explain_file"
    return "general"


def mentioned_files_hint(l: str) -> bool:
    return bool(re.search(r"\b[\w/-]+\.(py|js|ts|jsx|tsx|html|json)\b", l))


def _link(pid: int, path: str, line: int | None = None) -> dict:
    return {"path": path, "line": line}


def verify_citations(project_id: int, text: str) -> tuple[str, list[dict], int]:
    files = {r["path"]: r["loc"] or 0 for r in db.query(
        "SELECT path, loc FROM files WHERE project_id=? AND analyzed=1", (project_id,))}
    by_name: dict[str, list[str]] = {}
    for p in files:
        by_name.setdefault(p.rsplit("/", 1)[-1], []).append(p)
    cites, bad = [], 0

    def repl(m):
        nonlocal bad
        path, a, b = m.group(1), int(m.group(2)), m.group(3)
        real = path if path in files else (by_name.get(path, [None])[0] if len(by_name.get(path, [])) == 1 else None)
        if real and 1 <= a <= max(files[real], 1) and (not b or int(b) <= files[real] + 1):
            cites.append({"path": real, "line": a, "end": int(b) if b else None, "verified": True})
            return f"`{real}:{a}{'-' + b if b else ''}`"
        bad += 1
        cites.append({"path": path, "line": a, "verified": False})
        return f"`{path}:{a}{'-' + b if b else ''}` *(unverified reference)*"

    return CITATION_RE.sub(repl, text), cites, bad


def _findings(project_id: int, where: str = "", params: tuple = (), limit: int = 8) -> list[dict]:
    return [dict(r) for r in db.query(
        f"SELECT * FROM findings WHERE project_id=? AND status='open' AND category!='prompt_injection' {where} "
        f"ORDER BY priority DESC LIMIT ?", (project_id, *params, limit))]


def _fmt_finding(f: dict) -> str:
    verdict = {"likely_true": " · AI: likely real", "likely_false_positive": " · AI: likely false positive",
               "uncertain": " · AI: uncertain"}.get(f.get("ai_verdict") or "", "")
    return (f"- **[{SEVERITY_LABEL.get(f['severity'], f['severity'])}] {f['title']}** — `{f['file']}:{f['line_start']}` "
            f"({f['cwe']}, confidence {f['confidence']}{verdict}) [finding #{f['id']}]")


def _llm(project_id: int, question: str, blocks: list[DataBlock], history: list[dict], extra_rules: str = "") -> tuple[str | None, str | None]:
    provider = get_provider()
    ok, note = provider.available()
    if not ok:
        return None, note
    msgs = PromptBuilder().messages(question, blocks, ANSWER_RULES + ("\n" + extra_rules if extra_rules else ""),
                                    history=history)
    res = run_task("chat", msgs, project_id=project_id, temperature=0.2, max_tokens=700)
    if not res.ok:
        return None, res.error
    return res.text.strip(), None


def answer(project_id: int, question: str, page: dict | None = None, history: list[dict] | None = None) -> dict:
    page = page or {}
    history = history or []
    question = question.strip()[:2000]
    intent = classify(question, page)
    actions: list[dict] = []
    sources: list[dict] = []
    deterministic = ""
    blocks: list[DataBlock] | None = None
    extra_rules = ""
    finding = None
    offline = ""          # deterministic answer used only when the AI is unavailable
    if page.get("finding_id"):
        finding = db.row_dict(db.one("SELECT * FROM findings WHERE id=? AND project_id=?",
                                     (page["finding_id"], project_id)))

    if intent == "depends":
        targets = mentioned_files(project_id, question) or ([page["file"]] if page.get("file") else [])
        syms = mentioned_symbols(project_id, question)
        lines = []
        for t in targets[:2]:
            users = db.query("SELECT DISTINCT src_file, MIN(line) line, kind FROM relationships WHERE project_id=? "
                             "AND dst_file=? AND src_file!=? AND kind IN ('import','call') GROUP BY src_file, kind "
                             "ORDER BY src_file", (project_id, t, t))
            if users:
                lines.append(f"**Files that depend on `{t}`** (from the import/call graph):")
                lines += [f"- `{u['src_file']}:{u['line']}` ({'imports it' if u['kind'] == 'import' else 'calls into it'})"
                          for u in users]
            else:
                lines.append(f"No other analysed file imports or calls `{t}`.")
            sources.append({"type": "graph", "path": t})
        for s in syms[:3]:
            callers = db.query("SELECT src_file, src_symbol, line FROM relationships WHERE project_id=? AND kind='call' "
                               "AND dst_symbol=? AND dst_file=? ORDER BY src_file, line", (project_id, s["qualname"], s["path"]))
            if callers:
                lines.append(f"**`{s['qualname']}` ({s['path']}) is called from:**")
                lines += [f"- `{c['src_file']}:{c['line']}` in `{c['src_symbol']}`" for c in callers[:15]]
            elif not targets:
                lines.append(f"No callers of `{s['qualname']}` were found (calls are resolved approximately by name).")
        deterministic = "\n".join(lines) or "I couldn't identify which file or function you mean — name it, e.g. `auth.py`."
        return _finish(project_id, intent, deterministic, None, sources, actions, ai_note=None)

    if intent in ("findings", "similar"):
        if intent == "similar" and finding:
            rows = _findings(project_id, "AND category=? AND id!=?", (finding["category"], finding["id"]), 12)
            head = f"**Other {CATEGORIES[finding['category']]['name']} findings** (same category as #{finding['id']}):"
        else:
            cats = [c for c, rx in CATEGORY_WORDS.items() if re.search(rx, question.lower())]
            if re.search(r"auth(entication)?|login|sign[ -]?in", question.lower()):
                cats = list(AUTH_CATEGORIES | set(cats))
            if cats and not re.search(r"\b(top|first|most important|is (my|the|this) (code|project|app) secure)", question.lower()):
                rows = _findings(project_id, f"AND category IN ({','.join('?' * len(cats))})", tuple(cats), 12)
                head = "**Matching findings** (" + ", ".join(CATEGORIES[c]["short"] for c in cats) + "), highest priority first:"
            else:
                rows = _findings(project_id, limit=8)
                head = "**Highest-priority findings** (severity × confidence × exposure):"
        if rows:
            deterministic = head + "\n" + "\n".join(_fmt_finding(f) for f in rows)
            actions += [{"kind": "open_finding", "finding_id": f["id"], "label": f"Open #{f['id']}"} for f in rows[:3]]
        else:
            deterministic = "No open findings match that question among the scanners that ran."
        if re.search(r"secure\?|is (my|the|this) (code|project|app)", question.lower()):
            deterministic += ("\n\n*Sherlock Code can show evidence of problems; it can never prove the absence of "
                              "vulnerabilities.*")
        if rows and re.search(r"first|important|prioriti|why", question.lower()):
            pack = Pack(budget=config.settings.context_budget_chars)
            for f in rows[:3]:
                finding_blocks(project_id, f, pack)
            blocks = pack.blocks
            sources += pack.sources
            extra_rules = "Explain briefly which finding to fix first and why (impact, exposure, ease of fixing)."
        else:
            return _finish(project_id, intent, deterministic, None, sources, actions, ai_note=None)

    elif intent == "fix_status":
        if not finding:
            deterministic = "Open a finding first — then I can report its latest validation result."
        else:
            v = db.one("SELECT v.status, v.steps_json, p.origin FROM validation_results v JOIN patches p ON p.id=v.patch_id "
                       "WHERE p.finding_id=? ORDER BY v.id DESC LIMIT 1", (finding["id"],))
            if not v:
                deterministic = "No patch has been generated and validated for this finding yet."
                actions.append({"kind": "fix", "finding_id": finding["id"], "label": "Generate & validate a fix"})
            else:
                steps = db.loads(v["steps_json"], [])
                deterministic = f"**Latest validation: {v['status']}** ({v['origin']} patch)\n" + "\n".join(
                    f"- {s['name']}: **{s['status']}** — {s['detail']}" for s in steps)
        return _finish(project_id, intent, deterministic, None, sources, actions, ai_note=None)

    elif intent == "fix":
        if finding:
            actions.append({"kind": "fix", "finding_id": finding["id"], "label": f"Generate & validate a fix for #{finding['id']}"})
            deterministic = (f"I can generate a patch for **{finding['title']}**. It is applied only to a disposable copy, "
                             f"then syntax-checked, re-scanned and reviewed before you see a status. Use the button below.")
            pack = Pack(budget=config.settings.context_budget_chars)
            finding_blocks(project_id, finding, pack)
            blocks, sources = pack.blocks, pack.sources
            extra_rules = "Describe the fix approach in a few bullets; do not output a full patch here."
        else:
            deterministic = "Open the finding you want to fix (Evidence → a finding), then ask again or use its *Generate fix* button."
            return _finish(project_id, intent, deterministic, None, sources, actions, ai_note=None)

    elif intent == "readiness":
        from app.readiness.assess import latest_assessment
        a = latest_assessment(project_id)
        if not a:
            deterministic = "No readiness assessment yet."
            return _finish(project_id, intent, deterministic, None, sources, actions, ai_note=None)
        cats = [c for c in a["categories"] if c["applicability"] == "applicable" and c["score"] is not None]
        weakest = sorted(cats, key=lambda c: c["score"])[:4]
        deterministic = (f"**Estimated deployment readiness: {a['overall']:.0f}% — {a['label']}**"
                         + (f" ({a['cap_reason']})" if a["cap_reason"] else "") + "\n\nWeakest areas: "
                         + ", ".join(f"{c['name']} {c['score']:.0f}%" for c in weakest)
                         + "\n\nTop blockers:\n" + "\n".join(f"- [{b['severity']}] {b['title']} (`{b['location']}`)"
                                                           for b in (a["blockers_json"] or [])[:5])
                         + "\n\n*This is an estimate from static evidence, not a production-readiness certification.*")
        actions.append({"kind": "open", "url": f"/cases/{project_id}/readiness", "label": "Open readiness assessment"})
        return _finish(project_id, intent, deterministic, None, sources, actions, ai_note=None)

    elif intent == "show_code":
        f = finding or (_findings(project_id, limit=1) or [None])[0]
        if f:
            deterministic = (f"**{f['title']}** at `{f['file']}:{f['line_start']}`:\n\n```\n"
                             + file_lines(project_id, f["file"], f["line_start"] - 4, f["line_start"] + 4) + "\n```")
            actions.append({"kind": "open_finding", "finding_id": f["id"], "label": f"Open #{f['id']}"})
        else:
            deterministic = "There are no open findings to show."
        return _finish(project_id, intent, deterministic, None, sources, actions, ai_note=None)

    elif intent == "flow":
        routes = find_routes(project_id, question)
        pack = question_pack(project_id, question, page)
        if routes:
            trails = [trail_text(route_trail(project_id, r["id"])) for r in routes[:2]]
            deterministic = "**Request flow (derived from the code graph):**\n```\n" + "\n\n".join(trails) + "\n```"
            pack.blocks.insert(1, DataBlock("facts", "\n\n".join(trails)))
            for r in routes[:2]:
                t = route_trail(project_id, r["id"])
                node = t["tree"]
                if node.get("line_start"):
                    pack.add(DataBlock("code", file_lines(project_id, r["file"], node["line_start"],
                                                          (node.get("line_end") or node["line_start"]) + 1),
                                       r["file"], f"{node['line_start']}-{node.get('line_end')}"))
                for ch in node["children"][:3]:
                    if ch.get("line_start"):
                        pack.add(DataBlock("code", file_lines(project_id, ch["file"], ch["line_start"],
                                                              ch.get("line_end") or ch["line_start"]),
                                           ch["file"], f"{ch['line_start']}-{ch.get('line_end')}"))
                actions.append({"kind": "trail", "route_id": r["id"], "label": f"Follow the trail: {r['method']} {r['path']}"})
        blocks, sources = pack.blocks, pack.sources
        extra_rules = "Explain the flow step by step: entry route, checks performed, functions called, data access, response."

    elif intent == "project":
        from app.understanding.summaries import get_project_summary
        s = get_project_summary(project_id)
        pack = question_pack(project_id, question, page)
        if s:
            pack.blocks.insert(1, DataBlock("summary", f"{s.get('overview', '')}\n{s.get('architecture', '')}"))
        blocks, sources = pack.blocks, pack.sources
        actions.append({"kind": "open", "url": f"/cases/{project_id}/casemap", "label": "Open the Case Map"})

    elif intent == "explain_file":
        files = mentioned_files(project_id, question) or ([page["file"]] if page.get("file") else [])
        if files:
            from app.understanding.facts import file_facts
            fx = file_facts(project_id, files[0])
            if fx:
                parts = [f"**`{files[0]}`** — {fx['file']['language']}, role *{fx['file']['role']}*, {fx['file']['loc']} lines (structural facts):"]
                if fx["symbols"]:
                    parts.append("- Defines: " + ", ".join(f"`{x['qualname']}` (`{files[0]}:{x['line_start']}`)" for x in fx["symbols"][:12]))
                if fx["routes"]:
                    parts.append("- Routes: " + ", ".join(f"`{r['method']} {r['path']}` (auth {r['auth']})" for r in fx["routes"]))
                if fx["imports"]:
                    parts.append("- Imports project files: " + ", ".join(f"`{x}`" for x in fx["imports"]))
                if fx["external"]:
                    parts.append("- External packages: " + ", ".join(fx["external"]))
                parts.append("- Used by: " + (", ".join(f"`{x}`" for x in fx["used_by"]) or "no other file"))
                if fx["findings"]:
                    parts.append("- Evidence: " + "; ".join(f"[{x['severity']}] {x['title']} [finding #{x['id']}]" for x in fx["findings"][:6]))
                offline = "\n".join(parts)
        from app.understanding.summaries import get_file_summary
        pack = question_pack(project_id, question, {**page, "file": files[0] if files else page.get("file")})
        if files:
            s = get_file_summary(project_id, files[0])
            if s:
                pack.blocks.insert(1, DataBlock("summary", f"{s.get('purpose', '')}\n{s.get('summary', '')}", files[0]))
            actions.append({"kind": "open", "url": f"/cases/{project_id}/archives?file={files[0]}", "label": f"Open {files[0]}"})
        blocks, sources = pack.blocks, pack.sources

    else:
        pack = question_pack(project_id, question, page)
        blocks, sources = pack.blocks, pack.sources
        if finding:
            actions.append({"kind": "fix", "finding_id": finding["id"], "label": "Generate a fix"})

    text, err = _llm(project_id, question, blocks or [], history, extra_rules)
    if text is None:
        fallback = deterministic or offline
        if not fallback:
            hits = fts_search(project_id, question, 5)
            fallback = ("**AI is unavailable**, so here is what the index found for your question:\n" +
                        "\n".join(f"- `{h['file']}:{h['line_start']}`" + (f" in `{h['symbol']}`" if h["symbol"] else "")
                                  for h in hits)) if hits else "**AI is unavailable** and the index found nothing matching."
        return _finish(project_id, intent, fallback, None, sources, actions, ai_note=err)
    combined = (deterministic + "\n\n---\n\n" + text) if deterministic else text
    return _finish(project_id, intent, combined, text, sources, actions, ai_note=None)


def _finish(project_id, intent, markdown, ai_text, sources, actions, ai_note) -> dict:
    checked, cites, bad = verify_citations(project_id, markdown)
    return {"intent": intent, "markdown": checked, "ai_used": ai_text is not None, "ai_note": ai_note,
            "citations": cites, "unverified": bad, "sources": sources[:12], "actions": actions}


def chat_turn(project_id: int, session_id: int | None, question: str, page: dict | None) -> dict:
    if not session_id or not db.one("SELECT 1 FROM chat_sessions WHERE id=? AND project_id=?", (session_id, project_id)):
        session_id = db.insert("chat_sessions", {"project_id": project_id, "title": question[:80]})
    history = [{"role": r["role"], "content": r["content"]} for r in db.query(
        "SELECT role, content FROM chat_messages WHERE session_id=? ORDER BY id DESC LIMIT 6", (session_id,))][::-1]
    db.insert("chat_messages", {"session_id": session_id, "role": "user", "content": question,
                                "page_context": db.dumps(page or {})})
    res = answer(project_id, question, page, history)
    mid = db.insert("chat_messages", {"session_id": session_id, "role": "assistant", "content": res["markdown"],
                                      "intent": res["intent"], "citations_json": db.dumps(res["citations"]),
                                      "meta_json": db.dumps({k: res[k] for k in ("ai_used", "ai_note", "sources",
                                                                                 "actions", "unverified")})})
    res.update(session_id=session_id, message_id=mid)
    return res
