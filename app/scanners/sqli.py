"""SQL injection (CWE-89).

Python: an AST taint analysis.
  * Sources: Flask/FastAPI/Django request data (`request.args`, `.form`,
    `.json`, `get_json()`, `.values`, `.cookies`, `.headers`, `.data`,
    `request.GET/POST`) and URL path parameters of route handlers.
  * Propagation: assignments, augmented assignments, f-strings, `+`, `%`,
    `.format()`, `.join()` within a function, in statement order.
  * Sinks: `.execute()`, `.executemany()`, `.executescript()`, `.raw()`,
    `text()` whose query is built dynamically.
  * One level of inter-procedural tracing: a helper that builds SQL from one
    of its parameters is linked to callers that pass tainted data.
JavaScript/TypeScript: template literals / concatenation passed to
`query`/`execute`/`raw`/`db.all|get|run` containing request data.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

from app.scanners.base import RawFinding, ScanContext, Scanner, TrailStep
from app.indexer.js_index import mask, match_close, split_args

SINK_ATTRS = {"execute", "executemany", "executescript", "raw", "mogrify"}
REQUEST_ATTRS = {"args", "form", "values", "json", "get_json", "cookies", "headers", "data",
                 "GET", "POST", "query_params", "path_params", "view_args", "files"}
SQL_WORDS = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|WHERE|FROM|INTO|VALUES|ORDER\s+BY|LIMIT|JOIN|DROP|CREATE)\b", re.I)


def _names(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _is_request_source(node: ast.AST) -> str | None:
    """Return a label if the expression reads HTTP request data."""
    for n in ast.walk(node):
        if isinstance(n, ast.Attribute) and n.attr in REQUEST_ATTRS:
            base = n.value
            if isinstance(base, ast.Name) and base.id in ("request", "req"):
                return f"request.{n.attr}"
    return None


def _dynamic_sql(node: ast.AST) -> tuple[bool, str]:
    """Is this expression a dynamically built string that looks like SQL?"""
    consts = " ".join(c.value for c in ast.walk(node) if isinstance(c, ast.Constant) and isinstance(c.value, str))
    if isinstance(node, ast.JoinedStr):
        if any(isinstance(v, ast.FormattedValue) for v in node.values):
            return bool(SQL_WORDS.search(consts)), "f-string"
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        has_non_const = any(not isinstance(x, ast.Constant) for x in (node.left, node.right))
        kind = "string concatenation" if isinstance(node.op, ast.Add) else "% formatting"
        if has_non_const and consts:
            return bool(SQL_WORDS.search(consts)), kind
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format" \
            and isinstance(node.func.value, ast.Constant):
        return bool(SQL_WORDS.search(consts)), ".format()"
    return False, ""


@dataclass
class FuncTaint:
    file: str
    qualname: str
    name: str
    params: list[str]
    route_params: set[str]
    tainted: dict[str, list[TrailStep]] = field(default_factory=dict)        # request data
    param_taint: dict[str, tuple[str, list[TrailStep]]] = field(default_factory=dict)  # name -> (param, steps)
    dyn_vars: dict[str, tuple[ast.AST, str, int]] = field(default_factory=dict)
    calls: list[tuple[str, ast.Call, int]] = field(default_factory=list)
    param_sinks: list[tuple[str, int, str, list[TrailStep]]] = field(default_factory=list)


class SqlInjectionScanner(Scanner):
    name = "sherlock-sqli"
    label = "Sherlock taint analysis (SQL injection)"

    def run(self, ctx: ScanContext) -> list[RawFinding]:
        findings: list[RawFinding] = []
        funcs: list[FuncTaint] = []
        handlers = {(r["file"], r["handler"]): r for r in ctx.routes}
        for f in ctx.files_by_lang("Python"):
            tree = ctx.tree(f["path"])
            if tree is None:
                continue
            for qual, fn in _functions(tree):
                route = handlers.get((f["path"], qual))
                rparams = set((route or {}).get("params_json", {}).get("path", [])) if route else set()
                ft = FuncTaint(f["path"], qual, fn.name, [a.arg for a in fn.args.args], rparams)
                self._analyse(ctx, fn, ft, findings, route)
                funcs.append(ft)
        findings += self._interprocedural(ctx, funcs, handlers)
        for f in ctx.files_by_lang("JavaScript", "TypeScript"):
            findings += self._js(ctx, f["path"])
        return findings

    # ---- intra-procedural ------------------------------------------------------
    def _analyse(self, ctx, fn, ft: FuncTaint, findings, route):
        path = ft.file
        for p in ft.params:
            if p in ft.route_params:
                ft.tainted[p] = [TrailStep("source", path, fn.lineno, f"URL path parameter '{p}'",
                                           ctx.line(path, fn.lineno).strip())]
            elif p not in ("self", "cls"):
                ft.param_taint[p] = (p, [TrailStep("source", path, fn.lineno, f"function parameter '{p}'",
                                                   ctx.line(path, fn.lineno).strip())])

        def taint_of(expr):
            src = _is_request_source(expr)
            if src:
                return [TrailStep("source", path, expr.lineno, f"user input from {src}",
                                  ctx.line(path, expr.lineno).strip())], None
            for n in _names(expr):
                if n in ft.tainted:
                    return ft.tainted[n], None
            for n in _names(expr):
                if n in ft.param_taint:
                    return None, ft.param_taint[n]
            return None, None

        for stmt in _ordered_statements(fn.body):
            if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                value = stmt.value
                if value is None:
                    continue
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                tnames = [n for t in targets for n in _names(t)]
                steps, ptaint = taint_of(value)
                code = ctx.line(path, stmt.lineno).strip()
                dyn, kind = _dynamic_sql(value)
                for t in tnames:
                    if steps:
                        ft.tainted[t] = steps + [TrailStep("propagation", path, stmt.lineno, f"assigned to '{t}'", code)]
                    elif ptaint:
                        ft.param_taint[t] = (ptaint[0], ptaint[1] + [TrailStep("propagation", path, stmt.lineno,
                                                                                f"assigned to '{t}'", code)])
                    elif isinstance(stmt, ast.Assign) and t in ft.tainted and not isinstance(stmt, ast.AugAssign):
                        ft.tainted.pop(t, None)   # overwritten with clean data
                    if dyn:
                        ft.dyn_vars[t] = (value, kind, stmt.lineno)
            for node in _shallow_nodes(stmt):
                if not isinstance(node, ast.Call):
                    continue
                callee = node.func.attr if isinstance(node.func, ast.Attribute) else (
                    node.func.id if isinstance(node.func, ast.Name) else "")
                ft.calls.append((callee, node, node.lineno))
                is_sink = callee in SINK_ATTRS or callee == "text"
                if not is_sink or not node.args:
                    continue
                q = node.args[0]
                dyn, kind = _dynamic_sql(q)
                qexpr, qline = q, node.lineno
                if not dyn and isinstance(q, ast.Name) and q.id in ft.dyn_vars:
                    qexpr, kind, qline = ft.dyn_vars[q.id]
                    dyn = True
                if not dyn:
                    continue
                steps, ptaint = taint_of(qexpr)
                sink_code = ctx.line(path, node.lineno).strip()
                sink = TrailStep("sink", path, node.lineno, f"query built with {kind} is executed", sink_code)
                if steps:
                    findings.append(self._finding(ctx, path, node.lineno, kind, steps + [sink], route, confirmed=True))
                elif ptaint:
                    ft.param_sinks.append((ptaint[0], node.lineno, kind, ptaint[1] + [sink]))
                else:
                    findings.append(self._finding(ctx, path, node.lineno, kind, [sink], route, confirmed=False))

    def _finding(self, ctx, path, line, kind, trail, route, confirmed: bool) -> RawFinding:
        public = bool(route and route.get("auth") == "public")
        if confirmed:
            sev = "critical" if public else "high"
            title = "SQL injection: user input reaches a SQL query"
            msg = (f"User-controlled data flows into a SQL statement built with {kind} and executed without "
                   f"bound parameters.{' The endpoint does not require authentication.' if public else ''}")
            conf = "high"
        else:
            sev, conf = "low", "low"
            title = "Dynamically built SQL query"
            msg = (f"A SQL statement is built with {kind}. No user input was traced into it, but dynamic SQL "
                   f"is fragile; prefer bound parameters.")
        sym = ctx.enclosing_symbol(path, line)
        return RawFinding(
            category="sqli", title=title, severity=sev, confidence=conf, file=path, line_start=line,
            message=msg, tool="sherlock", rule_id="sqli-taint" if confirmed else "sqli-dynamic-string",
            snippet=ctx.snippet(path, line), trail=trail,
            related={"route": route["id"] if route else None, "symbol": sym["qualname"] if sym else None},
            data={"construction": kind})

    # ---- inter-procedural (one level) ---------------------------------------------
    def _interprocedural(self, ctx, funcs: list[FuncTaint], handlers) -> list[RawFinding]:
        out = []
        sinks = {}
        for ft in funcs:
            for (param, line, kind, steps) in ft.param_sinks:
                sinks.setdefault(ft.name, []).append((ft, param, line, kind, steps))
        if not sinks:
            return out
        reported = set()
        for caller in funcs:
            for callee, call, cline in caller.calls:
                if callee not in sinks:
                    continue
                for (target, param, sline, kind, steps) in sinks[callee]:
                    if target is caller:
                        continue
                    arg = None
                    if param in target.params:
                        idx = target.params.index(param)
                        if target.params and target.params[0] in ("self", "cls"):
                            idx -= 1
                        if 0 <= idx < len(call.args):
                            arg = call.args[idx]
                    for kw in call.keywords:
                        if kw.arg == param:
                            arg = kw.value
                    if arg is None:
                        continue
                    src_steps = None
                    srcl = _is_request_source(arg)
                    if srcl:
                        src_steps = [TrailStep("source", caller.file, cline, f"user input from {srcl}",
                                               ctx.line(caller.file, cline).strip())]
                    else:
                        for n in _names(arg):
                            if n in caller.tainted:
                                src_steps = caller.tainted[n]
                                break
                    if not src_steps:
                        continue
                    key = (target.file, sline)
                    if key in reported:
                        continue
                    reported.add(key)
                    route = handlers.get((caller.file, caller.qualname))
                    trail = src_steps + [
                        TrailStep("call", caller.file, cline, f"passed to {target.name}({param}=...)",
                                  ctx.line(caller.file, cline).strip())] + steps[1:]
                    out.append(self._finding(ctx, target.file, sline, kind, trail, route, confirmed=True))
        # helpers whose dynamic SQL is never reached by request data stay low-severity notes
        for ft in funcs:
            for (param, line, kind, steps) in ft.param_sinks:
                if (ft.file, line) not in reported:
                    f = self._finding(ctx, ft.file, line, kind, steps, None, confirmed=False)
                    f.message = (f"SQL is built with {kind} from the parameter '{param}'. No caller passing "
                                 f"request data was found, but any future caller could introduce injection.")
                    out.append(f)
        return out

    # ---- JavaScript -------------------------------------------------------------
    def _js(self, ctx: ScanContext, path: str) -> list[RawFinding]:
        text = ctx.text(path)
        masked = mask(text)
        out = []
        req_vars = {}
        for m in re.finditer(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*req\.(query|body|params|headers|cookies)\b[^;\n]*", text):
            req_vars[m.group(1)] = (m.group(0), text.count("\n", 0, m.start()) + 1)
        for m in re.finditer(r"(?:const|let|var)\s*\{([^}]*)\}\s*=\s*req\.(query|body|params)", text):
            for name in m.group(1).split(","):
                name = name.split(":")[-1].strip()
                if name:
                    req_vars[name] = (m.group(0), text.count("\n", 0, m.start()) + 1)
        for m in re.finditer(r"\.(query|execute|raw|all|get|run|prepare|exec)\s*\(", masked):
            open_p = m.end() - 1
            close_p = match_close(masked, open_p, "(", ")")
            args = split_args(masked, open_p + 1, close_p)
            if not args:
                continue
            a, b = args[0]
            arg = text[a:b].strip()
            line = text.count("\n", 0, m.start()) + 1
            dynamic = (arg.startswith("`") and "${" in arg) or (re.search(r"['\"`]\s*\+|\+\s*['\"`]", arg) is not None)
            if not dynamic or not SQL_WORDS.search(arg):
                continue
            src = None
            if re.search(r"req\.(query|body|params|headers|cookies)", arg):
                src = TrailStep("source", path, line, "user input read directly from req.*", ctx.line(path, line).strip())
            else:
                for v, (code, vline) in req_vars.items():
                    if re.search(rf"\b{re.escape(v)}\b", arg):
                        src = TrailStep("source", path, vline, f"user input assigned to '{v}'", code.strip()[:160])
                        break
            route = ctx.route_for(path, line)
            sink = TrailStep("sink", path, line, "string-built SQL passed to the database driver",
                             ctx.line(path, line).strip())
            kind = "template literal" if arg.startswith("`") else "string concatenation"
            out.append(self._finding(ctx, path, line, kind, ([src] if src else []) + [sink], route,
                                     confirmed=src is not None))
        return out


def _functions(tree):
    def walk(body, prefix):
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                q = prefix + node.name
                yield q, node
                yield from walk(node.body, q + ".")
            elif isinstance(node, ast.ClassDef):
                yield from walk(node.body, prefix + node.name + ".")
    yield from walk(tree.body, "")


def _ordered_statements(body):
    """Statements in source order, descending into control flow (not nested defs)."""
    for stmt in body:
        yield stmt
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        for fld in ("body", "orelse", "finalbody"):
            sub = getattr(stmt, fld, None)
            if isinstance(sub, list):
                yield from _ordered_statements(sub)
        for h in getattr(stmt, "handlers", []) or []:
            yield from _ordered_statements(h.body)


def _shallow_nodes(stmt):
    """Nodes belonging to this statement itself (not to nested statement bodies,
    which `_ordered_statements` yields separately)."""
    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return
    if isinstance(stmt, (ast.If, ast.While)):
        roots = [stmt.test]
    elif isinstance(stmt, (ast.For, ast.AsyncFor)):
        roots = [stmt.iter]
    elif isinstance(stmt, (ast.With, ast.AsyncWith)):
        roots = [i.context_expr for i in stmt.items]
    elif isinstance(stmt, ast.Try) or type(stmt).__name__ in ("TryStar", "Match"):
        roots = []
    else:
        roots = [stmt]
    for r in roots:
        yield from ast.walk(r)
