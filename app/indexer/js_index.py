"""JavaScript / TypeScript indexer.

A dependency-free lexical indexer: strings, template literals and comments
are first masked (same length, newlines kept) so that brace matching and
pattern searches cannot be fooled by code-like text inside strings. It
extracts functions, classes, imports/requires, approximate calls, Express
routes (with middleware → auth / rate-limit evidence) and router mounts.
Limitation (documented): it is not a full parser, so unusual code layouts
can be missed — this is reported as "approximate" in the UI.
"""
from __future__ import annotations

import re

from app.indexer.common import (DB_CALL_RE, Call, FileIndex, Import, Route, Symbol,
                                classify_route, path_params)

JS_KEYWORDS = {"if", "for", "while", "switch", "catch", "function", "return", "typeof", "new",
               "await", "async", "else", "do", "try", "with", "super", "import", "require",
               "constructor", "delete", "void", "yield", "in", "of", "instanceof"}


def mask(text: str) -> str:
    """Replace the contents of strings/comments/template literals with spaces."""
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = text.find("\n", i)
            j = n if j == -1 else j
            for k in range(i, j):
                out[k] = " "
            i = j
        elif c == "/" and nxt == "*":
            j = text.find("*/", i + 2)
            j = n if j == -1 else j + 2
            for k in range(i, j):
                if text[k] != "\n":
                    out[k] = " "
            i = j
        elif c in "'\"`":
            q = c
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == q:
                    break
                if q != "`" and text[j] == "\n":
                    break
                j += 1
            for k in range(i + 1, min(j, n)):
                if text[k] != "\n":
                    out[k] = " "
            i = j + 1
        else:
            i += 1
    return "".join(out)


def match_close(masked: str, open_pos: int, open_ch: str = "{", close_ch: str = "}") -> int:
    depth = 0
    for i in range(open_pos, len(masked)):
        ch = masked[i]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return len(masked) - 1


def split_args(masked: str, start: int, end: int) -> list[tuple[int, int]]:
    """Top-level comma split of masked[start:end] → spans."""
    spans, depth, s = [], 0, start
    for i in range(start, end):
        ch = masked[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            spans.append((s, i))
            s = i + 1
    spans.append((s, end))
    return [(a, b) for a, b in spans if masked[a:b].strip()]


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


FUNC_PATTERNS = [
    re.compile(r"\b(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\("),
    re.compile(r"\b(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*[^=]+)?=\s*(?:async\s+)?"
               r"(?:function\b|\([^)]*\)\s*(?::\s*[^=]+)?=>|[A-Za-z_$][\w$]*\s*=>)"),
]
CLASS_RE = re.compile(r"\b(?:export\s+(?:default\s+)?)?class\s+([A-Za-z_$][\w$]*)")
METHOD_RE = re.compile(r"^[ \t]+(?:static\s+|async\s+|public\s+|private\s+|protected\s+)*([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*(?::\s*[^{]+)?\{", re.M)
REQUIRE_RE = re.compile(r"(?:(?:const|let|var)\s+(\{[^}]*\}|[A-Za-z_$][\w$]*)\s*=\s*)?require\(\s*['\"]([^'\"]+)['\"]\s*\)")
IMPORT_RE = re.compile(r"^\s*import\s+(?:(.+?)\s+from\s+)?['\"]([^'\"]+)['\"]", re.M)
ROUTER_DEF_RE = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:express\s*\(\s*\)|express\.Router\s*\(|Router\s*\(|new\s+Hono\s*\(|fastify\s*\()")
ROUTE_CALL_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\.(get|post|put|patch|delete|all)\s*\(")
USE_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\.use\s*\(")
CALL_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\(")


def index_js(path: str, text: str, language: str = "JavaScript") -> FileIndex:
    fi = FileIndex(path=path, language=language)
    masked = mask(text)
    lines = text.splitlines()

    # ---- symbols --------------------------------------------------------
    spans: list[tuple[int, int, str]] = []
    for pi, pat in enumerate(FUNC_PATTERNS):
        for m in pat.finditer(masked):
            name = m.group(1)
            start = m.start()
            if pi == 0 or masked[m.start():m.end()].rstrip().endswith("function"):
                paren = masked.find("(", m.end() - 1)
                close = match_close(masked, paren, "(", ")") if paren != -1 else m.end()
                brace = masked.find("{", close)
                end = match_close(masked, brace) if brace != -1 else close
            else:  # arrow function: m.end() is just after '=>'
                k = m.end()
                while k < len(masked) and masked[k] in " \t\r\n":
                    k += 1
                if k < len(masked) and masked[k] == "{":
                    end = match_close(masked, k)
                else:
                    nl = masked.find("\n", k)
                    end = nl if nl != -1 else len(masked)
            ls, le = _line_of(text, start), _line_of(text, end)
            sig_line = lines[ls - 1].strip()[:160] if ls - 1 < len(lines) else name
            fi.symbols.append(Symbol(name, name, "function", ls, le, sig_line))
            spans.append((ls, le, name))
    for m in CLASS_RE.finditer(masked):
        name = m.group(1)
        brace = masked.find("{", m.end())
        if brace == -1:
            continue
        end = match_close(masked, brace)
        ls, le = _line_of(text, m.start()), _line_of(text, end)
        fi.symbols.append(Symbol(name, name, "class", ls, le, lines[ls - 1].strip()[:160]))
        body = masked[brace + 1:end]
        for mm in METHOD_RE.finditer(body):
            mname = mm.group(1)
            if mname in JS_KEYWORDS:
                continue
            abs_start = brace + 1 + mm.start(1)
            mb = masked.find("{", brace + 1 + mm.start())
            mend = match_close(masked, mb)
            mls, mle = _line_of(text, abs_start), _line_of(text, mend)
            fi.symbols.append(Symbol(mname, f"{name}.{mname}", "method", mls, mle, lines[mls - 1].strip()[:160]))
            spans.append((mls, mle, f"{name}.{mname}"))

    def enclosing(line: int) -> str:
        best = None
        for ls, le, q in spans:
            if ls <= line <= le and (best is None or ls >= best[0]):
                best = (ls, le, q)
        return best[2] if best else "<module>"

    for s in fi.symbols:
        if s.kind != "class" and DB_CALL_RE.search("\n".join(lines[s.line_start - 1:s.line_end])):
            fi.db_symbols.add(s.qualname)

    # ---- imports ---------------------------------------------------------
    aliases: dict[str, str] = {}
    for m in REQUIRE_RE.finditer(text):
        if masked[m.start():m.start() + 1].isspace() and not text[m.start()].isspace():
            continue  # inside a string/comment
        alias = m.group(1)
        names = [a.strip().split(":")[0].strip() for a in alias.strip("{}").split(",")] if alias and alias.startswith("{") else ([alias] if alias else [])
        fi.imports.append(Import(m.group(2), names, _line_of(text, m.start()), alias=alias if alias and not alias.startswith("{") else None))
        if alias and not alias.startswith("{"):
            aliases[alias] = m.group(2)
    for m in IMPORT_RE.finditer(text):
        clause = (m.group(1) or "").strip()
        names = re.findall(r"[A-Za-z_$][\w$]*", clause.replace(" as ", " "))
        default = clause.split(",")[0].strip() if clause and not clause.startswith(("{", "*")) else None
        fi.imports.append(Import(m.group(2), names, _line_of(text, m.start()), alias=default))
        if default:
            aliases[default] = m.group(2)

    # ---- calls -----------------------------------------------------------
    for m in CALL_RE.finditer(masked):
        name = m.group(1)
        if name in JS_KEYWORDS:
            continue
        prev = masked[max(0, m.start() - 9):m.start()]
        if prev.rstrip().endswith("function"):
            continue
        line = _line_of(text, m.start())
        fi.calls.append(Call(enclosing(line), name, line))

    # ---- routers, mounts, global middleware ---------------------------------
    routers = {m.group(1) for m in ROUTER_DEF_RE.finditer(masked)}
    uses_express = bool(re.search(r"require\(\s*['\"]express['\"]\s*\)|from\s+['\"]express['\"]", text))
    if uses_express:
        routers |= {"app", "router", "api", "server"}
    mounts, global_mw = [], []
    for m in USE_RE.finditer(masked):
        obj = m.group(1)
        open_p = m.end() - 1
        close_p = match_close(masked, open_p, "(", ")")
        args = split_args(masked, open_p + 1, close_p)
        if not args:
            continue
        texts_ = [text[a:b].strip() for a, b in args]
        first = texts_[0]
        prefix = first[1:-1] if first[:1] in "'\"`" and first[-1:] == first[:1] else None
        rest = texts_[1:] if prefix is not None else texts_
        for t in rest:
            mod = None
            mr = re.match(r"require\(\s*['\"]([^'\"]+)['\"]\s*\)", t)
            if mr:
                mod = mr.group(1)
            elif t in aliases:
                mod = aliases[t]
            if mod and prefix is not None:
                mw = [x[:80] for x in rest if x != t]
                mounts.append({"prefix": prefix, "module": mod, "obj": obj, "middleware": mw})
            global_mw.append({"obj": obj, "mw": t[:80], "prefix": prefix, "pos": m.start()})
    fi.facts = {"routers": sorted(routers), "mounts": mounts,
                "global_limit": any(re.search(r"limit|throttle|slowDown", g["mw"], re.I) for g in global_mw
                                    if g["obj"] in ("app", "server")),
                "global_mw": global_mw}

    # ---- routes ----------------------------------------------------------
    sym_by_name = {s.name: s for s in fi.symbols}
    for m in ROUTE_CALL_RE.finditer(masked):
        obj, method = m.group(1), m.group(2)
        if obj not in routers:
            continue
        open_p = m.end() - 1
        close_p = match_close(masked, open_p, "(", ")")
        args = split_args(masked, open_p + 1, close_p)
        if len(args) < 2:
            continue
        first = text[args[0][0]:args[0][1]].strip()
        if not (first[:1] in "'\"`" and first[-1:] == first[:1]):
            continue
        rpath = first[1:-1]
        handler_span = args[-1]
        mw_texts = [text[a:b].strip()[:80] for a, b in args[1:-1]]
        # router-level middleware registered with .use() before this route
        for g in global_mw:
            if g["obj"] == obj and g["pos"] < m.start() and (g["prefix"] is None or rpath.startswith(g["prefix"])):
                mw_texts.append(g["mw"])
        htext = text[handler_span[0]:handler_span[1]].strip()
        line = _line_of(text, m.start())
        if re.fullmatch(r"[A-Za-z_$][\w$.]*", htext):
            hname = htext.split(".")[-1]
            sym = sym_by_name.get(hname)
            body = "\n".join(lines[sym.line_start - 1:sym.line_end]) if sym else ""
            handler = sym.qualname if sym else htext
        else:
            body = htext
            handler = f"{method.upper()} {rpath} (inline handler, line {line})"
            spans.append((line, _line_of(text, handler_span[1]), handler))
        r = Route(method.upper() if method != "all" else "ANY", rpath, handler, line,
                  "Express" if uses_express else "JS router", router_obj=obj, middleware=mw_texts)
        r.params = {"path": path_params(rpath), **_js_request_params(body)}
        classify_route(r, body, "", fi.facts["global_limit"] and obj in ("app", "server"))
        r.handler_calls = list(dict.fromkeys(
            mm.group(1) for mm in CALL_RE.finditer(mask(body)) if mm.group(1) not in JS_KEYWORDS))[:40]
        fi.routes.append(r)
    # attribute inline-handler calls to the route pseudo-symbol
    for c in fi.calls:
        if c.src == "<module>":
            c.src = enclosing(c.line)
    return fi


def _js_request_params(body: str) -> dict:
    out = {}
    for src in ("query", "body", "params"):
        names = re.findall(rf"req\.{src}\.([A-Za-z_$][\w$]*)", body)
        names += re.findall(rf"req\.{src}\[\s*['\"]([\w$-]+)['\"]", body)
        for m in re.finditer(rf"\{{([^}}]*)\}}\s*=\s*req\.{src}\b", body):
            names += [n.strip().split(":")[0].strip() for n in m.group(1).split(",") if n.strip()]
        if names and src != "params":
            out["json" if src == "body" else "query"] = list(dict.fromkeys(names))
    if "req.file" in body:
        out["files"] = ["(file upload)"]
    return out
