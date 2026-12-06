"""Jinja filters, including a small *safe* markdown renderer for AI output:
everything is HTML-escaped first, then a limited markdown subset is applied,
so model output (which may echo repository text) can never inject markup."""
from __future__ import annotations

import html
import re
from urllib.parse import quote

from markupsafe import Markup

from app import db
from app.findings.taxonomy import CATEGORIES, SEVERITY_LABEL

CITE_RE = re.compile(r"<code>((?:[\w.-]+/)*[\w.-]+\.[A-Za-z0-9]{1,6}):(\d+)(?:-(\d+))?</code>")


def render_md(text: str | None, project_id: int | None = None) -> Markup:
    if not text:
        return Markup("")
    text = str(text).replace("\r\n", "\n")
    blocks, out = [], []
    # fenced code first (kept verbatim, escaped)
    def stash(m):
        blocks.append(f'<pre class="code-block"><code>{html.escape(m.group(2).strip(chr(10)))}</code></pre>')
        return f"\x00{len(blocks) - 1}\x00"
    text = re.sub(r"```(\w*)\n?(.*?)```", stash, text, flags=re.S)
    text = html.escape(text, quote=False)
    lines = text.split("\n")
    in_list = None
    para: list[str] = []

    def inline(s: str) -> str:
        s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
        s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
        s = re.sub(r"(?<![\w*])\*([^*\n]+)\*(?!\w)", r"<em>\1</em>", s)
        s = re.sub(r"\[finding #(\d+)\]", lambda m: f'<a href="/findings/{m.group(1)}">finding #{m.group(1)}</a>', s)
        if project_id:
            def link(m):
                path, line = m.group(1), m.group(2)
                href = f"/cases/{project_id}/archives?file={quote(path)}&line={line}"
                return f'<a class="cite" href="{href}"><code>{path}:{line}{"-" + m.group(3) if m.group(3) else ""}</code></a>'
            s = CITE_RE.sub(link, s)
        return s

    def flush_para():
        if para:
            out.append("<p>" + inline(" ".join(para)) + "</p>")
            para.clear()

    def close_list():
        nonlocal in_list
        if in_list:
            out.append(f"</{in_list}>")
            in_list = None

    for raw in lines:
        line = raw.rstrip()
        if re.fullmatch(r"\x00\d+\x00", line.strip()):
            flush_para(); close_list()
            out.append(line.strip())
            continue
        m_ul = re.match(r"^\s*[-*•]\s+(.*)", line)
        m_ol = re.match(r"^\s*\d+[.)]\s+(.*)", line)
        m_h = re.match(r"^(#{1,4})\s+(.*)", line)
        if m_h:
            flush_para(); close_list()
            out.append(f"<h4>{inline(m_h.group(2))}</h4>")
        elif m_ul or m_ol:
            flush_para()
            kind = "ul" if m_ul else "ol"
            if in_list != kind:
                close_list()
                out.append(f"<{kind}>")
                in_list = kind
            out.append(f"<li>{inline((m_ul or m_ol).group(1))}</li>")
        elif line.strip() in ("---", "***"):
            flush_para(); close_list()
            out.append("<hr>")
        elif not line.strip():
            flush_para(); close_list()
        else:
            close_list()
            para.append(line.strip())
    flush_para(); close_list()
    result = "\n".join(out)
    result = re.sub(r"\x00(\d+)\x00", lambda m: blocks[int(m.group(1))], result)
    return Markup(result)


def register_filters(app):
    app.jinja_env.filters["md"] = render_md
    app.jinja_env.filters["fromjson"] = lambda s: db.loads(s, s if isinstance(s, (list, dict)) else None)
    app.jinja_env.filters["sevlabel"] = lambda s: SEVERITY_LABEL.get(s, (s or "").title())
    app.jinja_env.filters["catname"] = lambda c: CATEGORIES.get(c, {}).get("name", c)
    app.jinja_env.filters["catshort"] = lambda c: CATEGORIES.get(c, {}).get("short", c)
    app.jinja_env.filters["pct"] = lambda v: "—" if v is None else f"{float(v):.0f}%"
    app.jinja_env.filters["basename"] = lambda p: (p or "").rsplit("/", 1)[-1]
    app.jinja_env.globals["CATEGORIES"] = CATEGORIES
