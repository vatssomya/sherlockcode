"""Shared structures for language indexers."""
from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class Symbol:
    name: str
    qualname: str
    kind: str
    line_start: int
    line_end: int
    signature: str = ""
    doc: str = ""


@dataclass
class Import:
    module: str            # as written ('app.models', './db', 'express')
    names: list[str]
    line: int
    level: int = 0         # python relative import level
    alias: str | None = None   # js: const <alias> = require(...)


@dataclass
class Call:
    src: str               # caller qualname ('<module>' for top level)
    callee: str            # simple name of the called function
    line: int


@dataclass
class Route:
    method: str
    path: str
    handler: str           # qualname
    line: int
    framework: str
    router_obj: str = ""   # decorator / router variable name (for prefixes)
    middleware: list[str] = field(default_factory=list)
    auth: str = "public"   # required | public | unknown
    auth_evidence: str = ""
    authz: str = "not_applicable"
    authz_evidence: str = ""
    rate_limit: str = "missing"
    params: dict = field(default_factory=dict)
    db_access: bool = False
    handler_calls: list[str] = field(default_factory=list)
    ownership: str = ""


@dataclass
class FileIndex:
    path: str
    language: str
    symbols: list[Symbol] = field(default_factory=list)
    imports: list[Import] = field(default_factory=list)
    calls: list[Call] = field(default_factory=list)
    routes: list[Route] = field(default_factory=list)
    db_symbols: set[str] = field(default_factory=set)     # qualnames that touch the DB
    facts: dict = field(default_factory=dict)            # prefixes, mounts, global limiter...
    parse_error: str | None = None


AUTH_DECORATOR_RE = re.compile(
    r"(login_required|jwt_required|auth_required|requires?_auth|token_required|"
    r"permission_required|admin_required|roles?_required|authenticated|"
    r"fresh_jwt_required|requires?_login|verify_jwt|protected|authorize)", re.I)
AUTH_BODY_RE = re.compile(
    r"(if\s+not\s+session|session\.get\(\s*['\"]user|['\"]user\w*['\"]\s+(not\s+)?in\s+session|"
    r"session\[\s*['\"]user\w*['\"]\s*\]\s*[!=]=|current_user\.is_authenticated|get_current_user\(|"
    r"verify_token\(|decode_token\(|jwt\.decode\(|request\.headers\.get\(\s*['\"]Authorization|"
    r"if\s*\(\s*!\s*req\.user|req\.user\.|req\.session\.user|req\.headers\.authorization|jwt\.verify\()", re.I)
OWNERSHIP_RE = re.compile(
    r"(current_user\.id|current_user\.get_id|session\[\s*['\"]user_id['\"]\s*\]|session\.get\(\s*['\"]user_id|"
    r"g\.user|owner_id|\.user_id\s*[!=]=|user_id\s*=\s*\?|user_id\s*=\s*%s|user_id\s*=\s*:|"
    r"filter_by\([^)]*user_id|AND\s+user_id|WHERE\s+user_id|is_admin|\.role\b|has_role|"
    r"req\.user\.(id|_id)|req\.session\.userId|userId:\s*req\.|owner\b|"
    r"user_id\s*==|[!=]=\s*user_id|\buserId\s*===?)", re.I)
USER_RESOURCE_RE = re.compile(
    r"(order|user|account|profile|invoice|payment|notification|message|address|cart|"
    r"document|file|upload|ticket|booking|subscription|wallet|card|note|setting)", re.I)
RATE_LIMIT_RE = re.compile(r"(limiter|rate_?limit|ratelimit|throttle|slow_?down|limits?\()", re.I)
DB_CALL_RE = re.compile(
    r"(\.execute(many)?\(|\.executescript\(|cursor\(|\.query\(|\.filter(_by)?\(|\.get_or_404\(|"
    r"\.query\.get\(|session\.(add|delete|commit)\(|\.raw\(|\.objects\.|\bfind(One|ById|All)?\(|"
    r"\.findOne\(|\.findById\(|\.findAll\(|\.findMany\(|\.findUnique\(|\.insert(One|Many)?\(|"
    r"\.update(One|Many)?\(|\.delete(One|Many)?\(|\.prepare\(|db\.(get|all|run)\(|\bknex\(|\bSELECT\s|\bINSERT\s+INTO|\bUPDATE\s+\w+\s+SET|\bDELETE\s+FROM)",
    re.I)
SENSITIVE_PATH_RE = re.compile(
    r"(admin|debug|internal|config|settings|users?\b|accounts?|delete|export|dump|backup|"
    r"metrics|actuator|console|manage|secret|token|keys?\b|logs?\b|orders?|payments?|invoices?)", re.I)
AUTH_PATH_RE = re.compile(r"(login|signin|sign-in|log-in|register|signup|sign-up|reset|forgot|"
                          r"password|otp|verify|token|auth|2fa|mfa)", re.I)
ID_PARAM_RE = re.compile(r"(^id$|_id$|Id$|^uid$|^pk$|^slug$|^uuid$|^key$)")


def path_params(path: str) -> list[str]:
    params = re.findall(r"<(?:[a-z_]+:)?([A-Za-z_][A-Za-z0-9_]*)>", path)       # flask
    params += re.findall(r"\{([A-Za-z_][A-Za-z0-9_]*)(?::[^}]*)?\}", path)       # fastapi
    params += re.findall(r":([A-Za-z_][A-Za-z0-9_]*)", path)                    # express
    params += re.findall(r"\(\?P<([A-Za-z_][A-Za-z0-9_]*)>", path)               # django re_path
    return list(dict.fromkeys(params))


def id_params(params: list[str]) -> list[str]:
    return [p for p in params if ID_PARAM_RE.search(p)]


def classify_route(route: Route, body: str, decorators_text: str, global_limit: bool) -> None:
    """Fill auth / authz / rate-limit / db fields from the handler text."""
    if AUTH_DECORATOR_RE.search(decorators_text) or any(AUTH_DECORATOR_RE.search(m) for m in route.middleware) \
            or any(re.search(r"auth|passport|jwt|ensure|protect|verify", m, re.I) for m in route.middleware):
        route.auth = "required"
        dm = AUTH_DECORATOR_RE.search(decorators_text)
        names = [m for m in route.middleware if re.search(r"auth|passport|jwt|ensure|protect|verify|login", m, re.I)]
        route.auth_evidence = ("decorator: " + dm.group(0)) if dm else ("middleware: " + ", ".join(names)[:100])
    elif AUTH_BODY_RE.search(body):
        route.auth = "required"
        m = AUTH_BODY_RE.search(body)
        route.auth_evidence = f"in-handler check: {m.group(0)[:60]}"
    else:
        route.auth = "public"
        route.auth_evidence = "no authentication decorator, middleware or in-handler check found"

    if RATE_LIMIT_RE.search(decorators_text) or any(RATE_LIMIT_RE.search(m) for m in route.middleware):
        route.rate_limit = "route"
    elif global_limit:
        route.rate_limit = "global"
    else:
        route.rate_limit = "missing"

    route.db_access = bool(DB_CALL_RE.search(body))
    m = OWNERSHIP_RE.search(body)
    route.ownership = m.group(0)[:50] if m else ""
    finalize_authz(route)


def finalize_authz(route: Route) -> None:
    """Authorization (IDOR) status. Re-run after auth/db facts change."""
    ids = id_params(route.params.get("path", []))
    if not ids:
        route.authz, route.authz_evidence = "not_applicable", "no object identifier in the path"
    elif route.ownership:
        route.authz, route.authz_evidence = "checked", f"ownership/role reference: {route.ownership}"
    elif route.auth != "required" and not USER_RESOURCE_RE.search(route.path):
        route.authz = "not_applicable"
        route.authz_evidence = "public lookup of a non-user resource (catalogue-style); no per-user ownership expected"
    elif route.db_access:
        route.authz = "missing"
        route.authz_evidence = (f"path parameter '{ids[0]}' is used to load data but no ownership "
                                f"or role check was found in the handler")
    else:
        route.authz = "unknown"
        route.authz_evidence = "object identifier present; data access happens outside the handler"
