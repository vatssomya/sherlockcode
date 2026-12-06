"""Debug / insecure configuration (CWE-489, CWE-16, CWE-295, CWE-942)."""
from __future__ import annotations

import ast
import re
from pathlib import PurePosixPath

from app.indexer.js_index import mask
from app.scanners.base import RawFinding, ScanContext, Scanner


def _name(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        b = _name(node.value)
        return f"{b}.{node.attr}" if b else node.attr
    if isinstance(node, ast.Subscript):
        return _name(node.value) + "[" + (str(node.slice.value) if isinstance(node.slice, ast.Constant) else "?") + "]"
    return ""


def _true(node) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


class ConfigScanner(Scanner):
    name = "sherlock-config"
    label = "Sherlock configuration checks"

    def run(self, ctx: ScanContext) -> list[RawFinding]:
        out = []
        for f in ctx.files:
            path = f["path"]
            if ctx.is_test(path):
                continue
            if f["language"] == "Python":
                out += self._python(ctx, path)
            elif f["language"] in ("JavaScript", "TypeScript") and not ctx.is_client_side(path):
                out += self._js(ctx, path)
            elif f["language"] == "Env":
                out += self._env(ctx, path)
        return out

    def _f(self, ctx, path, line, title, sev, conf, rule, msg, cwe="CWE-489") -> RawFinding:
        return RawFinding(category="insecure_config", title=title, severity=sev, confidence=conf, file=path,
                          line_start=line, message=msg, tool="sherlock", rule_id=rule, cwe=cwe,
                          snippet=ctx.snippet(path, line))

    def _python(self, ctx, path) -> list[RawFinding]:
        tree = ctx.tree(path)
        if tree is None:
            return []
        out = []
        main_guard_lines = set()
        for node in tree.body:
            if isinstance(node, ast.If) and "__main__" in (ast.get_source_segment(ctx.text(path), node.test) or ""):
                main_guard_lines.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fn = _name(node.func)
                kws = {k.arg: k.value for k in node.keywords if k.arg}
                if fn.endswith(".run") and _true(kws.get("debug")):
                    guarded = node.lineno in main_guard_lines
                    out.append(self._f(ctx, path, node.lineno, "Debug mode enabled in app.run()", "high", "high",
                                       "flask-debug-run",
                                       "The Werkzeug debugger allows arbitrary code execution from the browser if "
                                       "this is reachable. " + ("It is inside the `__main__` guard, so it matters "
                                       "whenever the app is started with `python app.py` (common for vibecoded "
                                       "deployments)." if guarded else "")))
                if fn.split(".")[-1] == "CORS":
                    src = ast.get_source_segment(ctx.text(path), node) or ""
                    if "supports_credentials" in src and re.search(r"['\"]\*['\"]", src) or \
                            ("supports_credentials" in src and "origins" not in src):
                        out.append(self._f(ctx, path, node.lineno, "CORS allows any origin with credentials", "high",
                                           "high", "cors-wildcard-credentials",
                                           "Any website can make authenticated requests on behalf of your users.",
                                           cwe="CWE-942"))
                    elif "origins" not in src and "resources" not in src:
                        out.append(self._f(ctx, path, node.lineno, "CORS enabled for every origin", "low", "medium",
                                           "cors-wildcard", "All origins may read responses. Restrict `origins` to "
                                           "your own front-end domains.", cwe="CWE-942"))
                if fn.split(".")[-1] in ("get", "post", "put", "delete", "request", "patch") and fn.startswith(("requests", "httpx", "session")) \
                        and isinstance(kws.get("verify"), ast.Constant) and kws["verify"].value is False:
                    out.append(self._f(ctx, path, node.lineno, "TLS certificate verification disabled", "medium",
                                       "high", "tls-verify-false",
                                       "verify=False allows man-in-the-middle attacks on outbound calls.",
                                       cwe="CWE-295"))
                if fn.endswith("_create_unverified_context"):
                    out.append(self._f(ctx, path, node.lineno, "Unverified SSL context", "medium", "high",
                                       "ssl-unverified", "Certificate checks are disabled.", cwe="CWE-295"))
            elif isinstance(node, ast.Assign):
                for t in node.targets:
                    name = _name(t)
                    short = name.split(".")[-1].split("[")[-1].rstrip("]").strip("'\"")
                    if short.upper() == "DEBUG" and _true(node.value) or name.endswith("debug") and _true(node.value) \
                            or name.endswith("['DEBUG']") and _true(node.value):
                        out.append(self._f(ctx, path, node.lineno, "DEBUG enabled in configuration", "high", "high",
                                           "debug-true-config",
                                           "DEBUG=True exposes detailed error pages and internals. Drive it from an "
                                           "environment variable that defaults to False."))
                    elif short.upper() == "ALLOWED_HOSTS" and "'*'" in (ast.get_source_segment(ctx.text(path), node.value) or "").replace('"', "'"):
                        out.append(self._f(ctx, path, node.lineno, "ALLOWED_HOSTS accepts any host", "medium", "high",
                                           "django-allowed-hosts", "Host-header attacks become possible.",
                                           cwe="CWE-16"))
                    elif short.upper() in ("SESSION_COOKIE_SECURE", "CSRF_COOKIE_SECURE") and \
                            isinstance(node.value, ast.Constant) and node.value.value is False:
                        out.append(self._f(ctx, path, node.lineno, f"{short.upper()} disabled", "low", "high",
                                           "insecure-cookie", "Session cookies can be sent over plain HTTP.",
                                           cwe="CWE-614"))
                    elif short.upper() in ("SESSION_COOKIE_HTTPONLY",) and isinstance(node.value, ast.Constant) \
                            and node.value.value is False:
                        out.append(self._f(ctx, path, node.lineno, "Session cookie readable by JavaScript", "medium",
                                           "high", "cookie-httponly-false",
                                           "Any XSS can steal the session cookie.", cwe="CWE-1004"))
                    elif short.upper() in ("WTF_CSRF_ENABLED",) and isinstance(node.value, ast.Constant) \
                            and node.value.value is False:
                        out.append(self._f(ctx, path, node.lineno, "CSRF protection disabled", "medium", "high",
                                           "csrf-disabled", "Forms can be submitted cross-site.", cwe="CWE-352"))
        return out

    def _js(self, ctx, path) -> list[RawFinding]:
        text = ctx.text(path)
        masked = mask(text)
        out = []

        def line_of(pos):
            return text.count("\n", 0, pos) + 1

        for m in re.finditer(r"\bcors\s*\(\s*\)", masked):
            out.append(self._f(ctx, path, line_of(m.start()), "CORS enabled for every origin", "low", "medium",
                               "cors-wildcard", "cors() with no options allows all origins.", cwe="CWE-942"))
        for m in re.finditer(r"\bcors\s*\(\s*\{", masked):
            seg = text[m.start(): m.start() + 300]
            if re.search(r"origin\s*:\s*(['\"]\*['\"]|true)", seg) and re.search(r"credentials\s*:\s*true", seg):
                out.append(self._f(ctx, path, line_of(m.start()), "CORS reflects any origin with credentials", "high",
                                   "high", "cors-wildcard-credentials", "Any site can make authenticated requests.",
                                   cwe="CWE-942"))
        for m in re.finditer(r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0", text):
            out.append(self._f(ctx, path, line_of(m.start()), "TLS verification disabled globally", "high", "high",
                               "node-tls-reject-0", "All outbound TLS connections accept any certificate.",
                               cwe="CWE-295"))
        for m in re.finditer(r"rejectUnauthorized\s*:\s*false", masked):
            out.append(self._f(ctx, path, line_of(m.start()), "TLS certificate verification disabled", "medium",
                               "high", "tls-reject-unauthorized-false", "Man-in-the-middle attacks are possible.",
                               cwe="CWE-295"))
        for m in re.finditer(r"app\.use\(\s*errorhandler\(\s*\)\s*\)", masked):
            out.append(self._f(ctx, path, line_of(m.start()), "Development error handler enabled", "medium", "high",
                               "express-errorhandler", "errorhandler() prints stack traces to clients."))
        for m in re.finditer(r"(?:\bdebug|DEBUG)\s*[:=]\s*true\b", masked):
            out.append(self._f(ctx, path, line_of(m.start()), "Debug flag enabled", "low", "medium", "js-debug-true",
                               "A debug flag is hard-coded to true."))
        return out

    def _env(self, ctx, path) -> list[RawFinding]:
        name = PurePosixPath(path).name.lower()
        if any(x in name for x in ("example", "sample", "template", "development", ".dev", "local", "test")):
            return []
        out = []
        for i, line in enumerate(ctx.lines(path), 1):
            m = re.match(r"\s*(FLASK_DEBUG|DEBUG|DJANGO_DEBUG|APP_DEBUG)\s*=\s*['\"]?(1|true|True|yes|on)\b", line)
            if m:
                out.append(self._f(ctx, path, i, f"{m.group(1)} enabled in committed environment file", "medium",
                                   "high", "env-debug-true",
                                   "The committed environment file turns debug mode on. If it is used in "
                                   "production, error pages and the debugger are exposed."))
            m = re.match(r"\s*NODE_ENV\s*=\s*['\"]?development", line)
            if m:
                out.append(self._f(ctx, path, i, "NODE_ENV=development in committed environment file", "low", "high",
                                   "env-node-dev", "Express shows stack traces in development mode."))
        return out
