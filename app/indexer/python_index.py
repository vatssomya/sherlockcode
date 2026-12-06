"""Python indexer built on the standard-library `ast` module.

Parsing never executes the code. Extracts symbols, imports, approximate
calls, Flask/FastAPI/Django routes (with auth, authorization, rate-limit and
DB-access evidence), and module-level facts such as blueprint prefixes and
global rate limiters.
"""
from __future__ import annotations

import ast
import re

from app.indexer.common import (DB_CALL_RE, Call, FileIndex, Import, Route, Symbol,
                                classify_route, path_params)

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def _src(node: ast.AST, lines: list[str]) -> str:
    start = getattr(node, "lineno", 1) - 1
    end = getattr(node, "end_lineno", start + 1)
    return "\n".join(lines[start:end])


def _name_of(node: ast.AST) -> str:
    """Dotted name for Name/Attribute/Call(func) nodes."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _name_of(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _name_of(node.func)
    return ""


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _kw(call: ast.Call, name: str) -> ast.AST | None:
    for k in call.keywords:
        if k.arg == name:
            return k.value
    return None


def _str_list(node: ast.AST | None) -> list[str]:
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
    return []


def _signature(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    args = [a.arg for a in fn.args.posonlyargs + fn.args.args]
    if fn.args.vararg:
        args.append("*" + fn.args.vararg.arg)
    args += [a.arg for a in fn.args.kwonlyargs]
    if fn.args.kwarg:
        args.append("**" + fn.args.kwarg.arg)
    prefix = "async def" if isinstance(fn, ast.AsyncFunctionDef) else "def"
    return f"{prefix} {fn.name}({', '.join(args)})"


def _request_params(body: str) -> dict:
    query = re.findall(r"request\.args\.get\(\s*['\"]([\w-]+)['\"]", body)
    query += re.findall(r"request\.args\[\s*['\"]([\w-]+)['\"]", body)
    form = re.findall(r"request\.form\.get\(\s*['\"]([\w-]+)['\"]", body)
    form += re.findall(r"request\.form\[\s*['\"]([\w-]+)['\"]", body)
    js = re.findall(r"(?:request\.json|request\.get_json\(\)|data|payload|body)\.get\(\s*['\"]([\w-]+)['\"]", body)
    js += re.findall(r"(?:request\.json|data|payload|body)\[\s*['\"]([\w-]+)['\"]", body)
    out = {}
    if query:
        out["query"] = list(dict.fromkeys(query))
    if form:
        out["form"] = list(dict.fromkeys(form))
    if js:
        out["json"] = list(dict.fromkeys(js))
    if "request.files" in body:
        out["files"] = ["(file upload)"]
    return out


def index_python(path: str, text: str) -> FileIndex:
    fi = FileIndex(path=path, language="Python")
    try:
        tree = ast.parse(text, filename=path)
    except (SyntaxError, ValueError) as exc:
        fi.parse_error = f"{type(exc).__name__}: {exc}"[:200]
        return fi
    lines = text.splitlines()

    # ---- module-level facts -------------------------------------------
    blueprint_prefix: dict[str, str] = {}
    registered: list[dict] = []
    global_limit = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            fn = _name_of(node.value.func)
            target = node.targets[0]
            tname = target.id if isinstance(target, ast.Name) else ""
            if fn.endswith("Blueprint") or fn.endswith("APIRouter"):
                prefix = _const_str(_kw(node.value, "url_prefix")) or _const_str(_kw(node.value, "prefix")) or ""
                blueprint_prefix[tname] = prefix
            if fn.endswith("Limiter") and (_kw(node.value, "default_limits") is not None or
                                           _kw(node.value, "application_limits") is not None):
                global_limit = True
        if isinstance(node, ast.Call):
            fn = _name_of(node.func)
            if fn.endswith("register_blueprint") and node.args:
                registered.append({"name": _name_of(node.args[0]),
                                   "prefix": _const_str(_kw(node, "url_prefix")) or ""})
            if fn.endswith("include_router") and node.args:
                registered.append({"name": _name_of(node.args[0]),
                                   "prefix": _const_str(_kw(node, "prefix")) or ""})
    fi.facts = {"blueprint_prefix": blueprint_prefix, "registered": registered,
                "global_limit": global_limit,
                "has_main_guard": bool(re.search(r"^if\s+__name__\s*==\s*['\"]__main__['\"]", text, re.M))}

    # ---- imports --------------------------------------------------------
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                fi.imports.append(Import(a.name, [a.asname or a.name.split(".")[0]], node.lineno))
        elif isinstance(node, ast.ImportFrom):
            fi.imports.append(Import(node.module or "", [a.name for a in node.names], node.lineno, node.level))

    # ---- symbols, calls, routes ------------------------------------------
    def visit(body, prefix: str, in_class: bool):
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = f"{prefix}{node.name}"
                fi.symbols.append(Symbol(node.name, qual, "method" if in_class else "function",
                                         node.lineno, node.end_lineno or node.lineno, _signature(node),
                                         (ast.get_docstring(node) or "")[:300]))
                body_text = _src(node, lines)
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call):
                        callee = _name_of(sub.func).split(".")[-1]
                        if callee:
                            fi.calls.append(Call(qual, callee, sub.lineno))
                if DB_CALL_RE.search(body_text):
                    fi.db_symbols.add(qual)
                _routes_for(node, qual, body_text, fi, lines)
                visit(node.body, qual + ".", in_class=False)
            elif isinstance(node, ast.ClassDef):
                qual = f"{prefix}{node.name}"
                bases = ", ".join(_name_of(b) for b in node.bases)
                fi.symbols.append(Symbol(node.name, qual, "class", node.lineno, node.end_lineno or node.lineno,
                                         f"class {node.name}({bases})" if bases else f"class {node.name}",
                                         (ast.get_docstring(node) or "")[:300]))
                visit(node.body, qual + ".", in_class=True)

    visit(tree.body, "", in_class=False)
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call):
                    callee = _name_of(sub.func).split(".")[-1]
                    if callee:
                        fi.calls.append(Call("<module>", callee, sub.lineno))

    _add_url_rules(tree, fi, lines)
    if path.rsplit("/", 1)[-1] == "urls.py":
        _django_urls(tree, fi)
    return fi


def _routes_for(fn, qual: str, body_text: str, fi: FileIndex, lines: list[str]) -> None:
    for dec in fn.decorator_list:
        if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
            continue
        attr = dec.func.attr
        obj = _name_of(dec.func.value)
        if attr == "route" or attr == "api_route":
            methods = _str_list(_kw(dec, "methods")) or ["GET"]
        elif attr in HTTP_METHODS:
            methods = [attr.upper()]
        else:
            continue
        path = _const_str(dec.args[0]) if dec.args else _const_str(_kw(dec, "path")) or _const_str(_kw(dec, "rule"))
        if path is None:
            continue
        framework = "FastAPI" if attr in HTTP_METHODS and obj in ("app", "router", "api") and \
            "fastapi" in "".join(lines[:40]).lower() else "Flask"
        dec_text = "\n".join(_src(d, lines) for d in fn.decorator_list)
        # FastAPI dependency-injected auth: def h(user = Depends(get_current_user))
        sig = ""
        dep_text = " ".join(re.findall(r"Depends\(([^)]*)\)", "\n".join(lines[fn.lineno - 1: fn.body[0].lineno])))
        for m in methods:
            r = Route(method=m.upper(), path=path, handler=qual, line=fn.lineno, framework=framework,
                      router_obj=obj)
            r.params = {"path": path_params(path), **_request_params(body_text)}
            if dep_text:
                r.middleware.append(f"Depends({dep_text.strip()[:60]})")
            classify_route(r, body_text, dec_text + "\n" + sig, fi.facts.get("global_limit", False))
            calls = [c.callee for c in fi.calls if c.src == qual]
            r.handler_calls = list(dict.fromkeys(calls))[:40]
            fi.routes.append(r)


def _add_url_rules(tree, fi: FileIndex, lines: list[str]) -> None:
    funcs = {s.name: s for s in fi.symbols if s.kind == "function"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _name_of(node.func).endswith("add_url_rule") and node.args:
            path = _const_str(node.args[0])
            view = _kw(node, "view_func") or (node.args[2] if len(node.args) > 2 else None)
            vname = _name_of(view) if view is not None else ""
            if not path or not vname:
                continue
            methods = _str_list(_kw(node, "methods")) or ["GET"]
            sym = funcs.get(vname.split(".")[-1])
            body = "\n".join(lines[sym.line_start - 1: sym.line_end]) if sym else ""
            for m in methods:
                r = Route(m.upper(), path, sym.qualname if sym else vname, node.lineno, "Flask",
                          router_obj=_name_of(node.func).rsplit(".", 1)[0])
                r.params = {"path": path_params(path), **_request_params(body)}
                classify_route(r, body, "", fi.facts.get("global_limit", False))
                fi.routes.append(r)


def _django_urls(tree, fi: FileIndex) -> None:
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _name_of(node.func) in ("path", "re_path", "url") and len(node.args) >= 2:
            p = _const_str(node.args[0])
            view = _name_of(node.args[1])
            if p is None or not view or _name_of(node.args[1]).endswith("include"):
                continue
            r = Route("ANY", "/" + p.lstrip("^").rstrip("$"), view, node.lineno, "Django")
            r.params = {"path": path_params(p)}
            r.auth, r.auth_evidence = "unknown", "Django view defined in another module (check decorators there)"
            r.authz, r.rate_limit = "unknown", "unknown"
            fi.routes.append(r)
