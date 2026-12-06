"""Information exposure through error messages (CWE-209 / CWE-200)."""
from __future__ import annotations

import ast
import re

from app.indexer.js_index import mask
from app.scanners.base import RawFinding, ScanContext, Scanner

RESPONSE_FUNCS = {"jsonify", "make_response", "Response", "JSONResponse", "HTTPException", "abort",
                  "render_template", "HttpResponse", "JsonResponse"}


class ExposureScanner(Scanner):
    name = "sherlock-exposure"
    label = "Sherlock information-exposure checks"

    def run(self, ctx: ScanContext) -> list[RawFinding]:
        out = []
        for f in ctx.files_by_lang("Python"):
            if not ctx.is_test(f["path"]):
                out += self._python(ctx, f["path"])
        for f in ctx.files_by_lang("JavaScript", "TypeScript"):
            if not ctx.is_test(f["path"]) and not ctx.is_client_side(f["path"]):
                out += self._js(ctx, f["path"])
        return out

    def _python(self, ctx: ScanContext, path: str) -> list[RawFinding]:
        tree = ctx.tree(path)
        if tree is None:
            return []
        out, seen = [], set()

        def leaks(expr, names: set[str]) -> str | None:
            for n in ast.walk(expr):
                if isinstance(n, ast.Call):
                    fn = n.func
                    fname = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
                    if fname in ("format_exc", "format_exception", "print_exc", "format_tb"):
                        return "stack trace"
                    if fname in ("str", "repr") and n.args and isinstance(n.args[0], ast.Name) and n.args[0].id in names:
                        return "exception message"
                if isinstance(n, ast.FormattedValue) and isinstance(n.value, ast.Name) and n.value.id in names:
                    return "exception message"
                if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id in names \
                        and n.attr in ("args", "message", "orig"):
                    return "exception details"
            return None

        def check(body_nodes, names: set[str]):
            for node in body_nodes:
                for sub in ast.walk(node):
                    target = None
                    if isinstance(sub, ast.Return) and sub.value is not None:
                        target = sub.value
                    elif isinstance(sub, ast.Call):
                        fn = sub.func
                        fname = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
                        if fname in RESPONSE_FUNCS:
                            target = sub
                    if target is None:
                        continue
                    what = leaks(target, names)
                    if what and sub.lineno not in seen:
                        seen.add(sub.lineno)
                        sev = "high" if what == "stack trace" else "medium"
                        out.append(RawFinding(
                            category="info_exposure", title=f"Internal {what} returned to the client",
                            severity=sev, confidence="high", file=path, line_start=sub.lineno,
                            message=f"The response includes the {what}. Attackers learn file paths, library "
                                    f"versions, SQL fragments and logic details from it.",
                            tool="sherlock", rule_id="error-details-in-response", snippet=ctx.snippet(path, sub.lineno)))

        for node in ast.walk(tree):
            if isinstance(node, ast.ExceptHandler) and node.name:
                check(node.body, {node.name})
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                decos = " ".join(ast.get_source_segment(ctx.text(path), d) or "" for d in node.decorator_list)
                if "errorhandler" in decos or "exception_handler" in decos:
                    names = {a.arg for a in node.args.args}
                    check(node.body, names)
            elif isinstance(node, ast.Call):
                fn = node.func
                fname = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
                if fname in RESPONSE_FUNCS and leaks(node, set()) == "stack trace" and node.lineno not in seen:
                    seen.add(node.lineno)
                    out.append(RawFinding(
                        category="info_exposure", title="Stack trace returned to the client", severity="high",
                        confidence="high", file=path, line_start=node.lineno,
                        message="A formatted traceback is included in an HTTP response.", tool="sherlock",
                        rule_id="traceback-in-response", snippet=ctx.snippet(path, node.lineno)))
        return out

    def _js(self, ctx: ScanContext, path: str) -> list[RawFinding]:
        text = ctx.text(path)
        masked = mask(text)
        out, seen = [], set()
        pat = re.compile(r"res(?:\.status\([^)]*\))?\.(send|json|end|write|render)\(([^;\n]*)")
        for m in pat.finditer(masked):
            line = text.count("\n", 0, m.start()) + 1
            args = text[m.start(2):m.end(2)]
            if re.search(r"\b(err|error|e|ex|exception)\.stack\b", args):
                what, sev = "stack trace", "high"
            elif re.search(r"\(\s*(err|error|ex|exception)\s*\)", "(" + args.strip().rstrip(")") + ")") or \
                    re.search(r":\s*(err|error|ex)\s*[,}]", args):
                what, sev = "raw error object", "medium"
            elif re.search(r"\b(err|error|e|ex)\.message\b", args):
                what, sev = "exception message", "low"
            else:
                continue
            if line in seen:
                continue
            seen.add(line)
            out.append(RawFinding(category="info_exposure", title=f"Internal {what} returned to the client",
                                  severity=sev, confidence="high" if sev != "low" else "medium", file=path,
                                  line_start=line,
                                  message=f"The HTTP response includes the {what}, revealing internal details.",
                                  tool="sherlock", rule_id="js-error-in-response", snippet=ctx.snippet(path, line)))
        return out
