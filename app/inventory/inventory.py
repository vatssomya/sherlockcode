"""Project inventory: what the project is made of, stated honestly.

Every item has a status: detected | not_detected | unknown | not_applicable,
plus the evidence (file paths) behind it. Nothing is guessed by the LLM.
"""
from __future__ import annotations

import re
from collections import Counter
from pathlib import Path, PurePosixPath

from app.ingest.filters import DEEP_LANGUAGES
from app.ingest.workspace import WalkResult, read_text
from app.inventory.manifests import Dependency, collect, is_manifest

DETECTED, NOT_DETECTED, UNKNOWN, NA = "detected", "not_detected", "unknown", "not_applicable"

PY_FRAMEWORKS = {
    "Flask": r"^\s*(from\s+flask\s+import|import\s+flask\b)",
    "Django": r"^\s*(from\s+django[\s.]|import\s+django\b)",
    "FastAPI": r"^\s*(from\s+fastapi\s+import|import\s+fastapi\b)",
    "SQLAlchemy": r"^\s*(from\s+(flask_)?sqlalchemy|import\s+sqlalchemy\b)",
    "Flask-Login": r"^\s*from\s+flask_login\s+import",
    "Flask-Limiter": r"^\s*from\s+flask_limiter",
    "Flask-WTF": r"^\s*from\s+flask_wtf",
    "Pydantic": r"^\s*from\s+pydantic\s+import",
    "Streamlit": r"^\s*import\s+streamlit",
}
JS_FRAMEWORKS = {
    "Express": "express", "React": "react", "Next.js": "next", "Vue": "vue",
    "Svelte": "svelte", "Angular": "@angular/core", "Mongoose": "mongoose",
    "Sequelize": "sequelize", "Prisma": "@prisma/client", "Knex": "knex",
    "Passport": "passport", "jsonwebtoken": "jsonwebtoken", "Helmet": "helmet",
    "express-rate-limit": "express-rate-limit", "Vite": "vite", "Socket.IO": "socket.io",
}
DB_PATTERNS = {
    "SQLite": r"\bsqlite3\b|sqlite:///|better-sqlite3",
    "PostgreSQL": r"psycopg2?|postgres(ql)?://|\bpg\b['\"]|from ['\"]pg['\"]",
    "MySQL": r"\bpymysql\b|mysql\.connector|mysql2?\b|mysql://",
    "MongoDB": r"\bpymongo\b|mongoose|mongodb(\+srv)?://|MongoClient",
    "SQLAlchemy ORM": r"sqlalchemy|db\.Model\b",
    "Prisma": r"@prisma/client|PrismaClient",
    "Redis": r"\bredis\b",
    "Supabase": r"supabase",
    "Firebase": r"firebase",
}
EXTERNAL_SERVICES = {
    "Stripe (payments)": r"\bstripe\b",
    "OpenAI API": r"\bopenai\b|api\.openai\.com",
    "Anthropic API": r"\banthropic\b",
    "AWS SDK": r"\bboto3\b|aws-sdk|@aws-sdk/",
    "Twilio": r"\btwilio\b",
    "SendGrid": r"sendgrid",
    "SMTP email": r"\bsmtplib\b|nodemailer",
    "Firebase": r"firebase",
    "Supabase": r"supabase",
    "Google APIs": r"googleapis|google\.cloud|maps\.googleapis",
    "HTTP client (outbound calls)": r"\brequests\.(get|post|put|delete)\(|\bhttpx\b|\baxios\b|\bfetch\(\s*['\"`]https?://",
}
ENV_PATTERNS = [
    r"os\.environ\.get\(\s*['\"]([A-Z][A-Z0-9_]{1,60})['\"]",
    r"os\.getenv\(\s*['\"]([A-Z][A-Z0-9_]{1,60})['\"]",
    r"os\.environ\[\s*['\"]([A-Z][A-Z0-9_]{1,60})['\"]\s*\]",
    r"process\.env\.([A-Z][A-Z0-9_]{1,60})",
    r"process\.env\[\s*['\"]([A-Z][A-Z0-9_]{1,60})['\"]\s*\]",
    r"import\.meta\.env\.([A-Z][A-Z0-9_]{1,60})",
]
PII_FIELDS = r"\b(email|e_mail|phone|mobile|address|full_?name|first_?name|last_?name|dob|date_of_birth|birth|aadhaar|ssn|passport|card_number|credit_card|gender)\b"
DEPLOY_FILES = {
    "dockerfile": "Dockerfile", "docker-compose.yml": "Docker Compose",
    "docker-compose.yaml": "Docker Compose", "compose.yaml": "Docker Compose",
    "procfile": "Procfile", "vercel.json": "Vercel", "netlify.toml": "Netlify",
    "render.yaml": "Render", "fly.toml": "Fly.io", "app.yaml": "Google App Engine",
    "railway.json": "Railway", "nginx.conf": "nginx", "gunicorn.conf.py": "Gunicorn config",
    "wsgi.py": "WSGI entry", "serverless.yml": "Serverless",
}
ENTRY_NAMES = {"app.py", "main.py", "wsgi.py", "asgi.py", "run.py", "manage.py", "server.py",
               "server.js", "index.js", "app.js", "main.js", "server.ts", "index.ts", "main.ts"}


def classify_role(rel: str, language: str | None) -> str:
    p = PurePosixPath(rel.lower())
    name, parts = p.name, p.parts
    stem = p.stem
    if any(x in ("tests", "test", "__tests__", "spec", "specs") for x in parts[:-1]) or \
            name.startswith("test_") or stem.endswith(("_test", ".test", ".spec")) or name == "conftest.py":
        return "test"
    if language in ("Markdown", "reStructuredText") or "docs" in parts[:-1] or name.startswith(("readme", "license", "changelog")):
        return "doc"
    if is_manifest(rel) or name in {"package-lock.json", "yarn.lock", "poetry.lock", "pipfile.lock", "pnpm-lock.yaml"}:
        return "manifest"
    if name in DEPLOY_FILES or name.startswith("dockerfile") or ".github" in parts or name.endswith(".dockerfile"):
        return "deploy"
    if language in ("Env", "INI", "TOML", "YAML", "Config") or stem in ("config", "settings", "conf", "configuration") \
            or name in ("config.js", "config.ts", ".gitignore"):
        return "config"
    if language == "HTML" and ("templates" in parts or "views" in parts):
        return "template"
    if re.search(r"auth|login|session|jwt|security|permission|oauth|passport|token", stem):
        return "auth"
    if stem in ("routes", "views", "urls", "api", "endpoints", "controllers", "router") or \
            any(x in ("routes", "views", "api", "controllers", "routers", "endpoints") for x in parts[:-1]):
        return "route"
    if stem in ("models", "model", "schema", "schemas", "entities") or \
            any(x in ("models", "entities", "schemas") for x in parts[:-1]):
        return "model"
    if stem in ("db", "database", "repository", "repositories", "dao", "queries") or \
            any(x in ("db", "database", "repositories", "migrations") for x in parts[:-1]):
        return "db"
    if any(x in ("services", "service", "lib", "utils", "helpers", "core") for x in parts[:-1]) or \
            stem in ("services", "utils", "helpers"):
        return "service"
    if language in ("HTML", "CSS", "Vue", "Svelte") or p.suffix in (".jsx", ".tsx") or \
            any(x in ("static", "public", "frontend", "client", "components", "pages", "src") for x in parts[:-1]) and language in ("JavaScript", "TypeScript"):
        return "frontend"
    return "module"


def _item(status: str, value=None, evidence=None, note: str | None = None) -> dict:
    return {"status": status, "value": value, "evidence": (evidence or [])[:12], "note": note}


def build_inventory(root: Path, walked: WalkResult, project_name: str) -> tuple[dict, dict, list[Dependency], dict[str, str]]:
    """Returns (inventory, profile, dependencies, roles-by-path)."""
    files = [f for f in walked.files if f.analyzed]
    lang_of = {f.path: f.language for f in files}
    all_paths = [f.path for f in walked.files]
    roles = {f.path: classify_role(f.path, f.language) for f in files}

    lang_counter = Counter(f.language for f in files if f.language)
    loc_by_lang: Counter = Counter()
    for f in files:
        if f.language:
            loc_by_lang[f.language] += f.loc

    texts: dict[str, str] = {}
    for f in files:
        if f.language in DEEP_LANGUAGES or f.language in ("HTML", "Env", "Vue", "Svelte"):
            try:
                texts[f.path] = read_text(root, f.path)
            except (OSError, ValueError):
                pass

    deps, lockfiles = collect(root, all_paths)
    dep_names = {d.name.lower() for d in deps}

    def grep(pattern: str, langs=None, flags=re.MULTILINE | re.IGNORECASE) -> list[str]:
        rx = re.compile(pattern, flags)
        out = []
        for path, text in texts.items():
            if langs and lang_of.get(path) not in langs:
                continue
            if rx.search(text):
                out.append(path)
        return out

    frameworks: dict[str, list[str]] = {}
    for fw, pat in PY_FRAMEWORKS.items():
        hits = grep(pat, {"Python"})
        if hits or fw.lower().replace("-", "_") in {n.replace("-", "_") for n in dep_names}:
            frameworks[fw] = hits or ["(dependency manifest)"]
    for fw, pkg in JS_FRAMEWORKS.items():
        hits = grep(r"(require\(\s*['\"]" + re.escape(pkg) + r"['\"]\s*\)|from\s+['\"]" + re.escape(pkg) + r"(/[^'\"]*)?['\"])",
                    {"JavaScript", "TypeScript"})
        if hits or pkg in dep_names:
            frameworks[fw] = hits or ["package.json"]

    pkg_managers = []
    if any(p.endswith("requirements.txt") or "/requirements" in p or p.startswith("requirements") for p in all_paths):
        pkg_managers.append("pip (requirements.txt)")
    if any(p.endswith("pyproject.toml") for p in all_paths):
        pkg_managers.append("pyproject (pip/poetry)")
    if any(p.lower().endswith("pipfile") for p in all_paths):
        pkg_managers.append("Pipenv")
    if any(p.endswith("package.json") for p in all_paths):
        if any(p.endswith("yarn.lock") for p in all_paths):
            pkg_managers.append("yarn")
        elif any(p.endswith("pnpm-lock.yaml") for p in all_paths):
            pkg_managers.append("pnpm")
        else:
            pkg_managers.append("npm")

    entry = sorted(p for p, r in roles.items() if PurePosixPath(p).name.lower() in ENTRY_NAMES
                   and r not in ("frontend", "template", "test"))
    entry += [p for p in grep(r"^if\s+__name__\s*==\s*['\"]__main__['\"]", {"Python"}) if p not in entry]
    entry += [p for p in grep(r"\.listen\(\s*[\w.]+", {"JavaScript", "TypeScript"})
              if p not in entry and roles.get(p) not in ("frontend", "test")]

    db_usage = {name: hits for name, pat in DB_PATTERNS.items() if (hits := grep(pat, {"Python", "JavaScript", "TypeScript"}))}
    external = {name: hits for name, pat in EXTERNAL_SERVICES.items() if (hits := grep(pat, {"Python", "JavaScript", "TypeScript"}))}
    auth_files = sorted(set(grep(r"login_required|jwt|check_password|verify_password|bcrypt|passport\.|authenticate|session\[['\"]user|current_user|flask_login|werkzeug\.security", {"Python", "JavaScript", "TypeScript"})))
    authz_files = sorted(set(grep(r"permission|is_admin|role\s*==|\.role\b|owner_id|user_id\s*[!=]=|[!=]=\s*user_id|AND\s+user_id|admin_required|has_role|authorize", {"Python", "JavaScript", "TypeScript"})))

    env_vars: dict[str, list[str]] = {}
    for path, text in texts.items():
        for pat in ENV_PATTERNS:
            for m in re.finditer(pat, text):
                env_vars.setdefault(m.group(1), []).append(path)
        if PurePosixPath(path).name.lower().startswith(".env"):
            for m in re.finditer(r"^\s*([A-Z][A-Z0-9_]{1,60})\s*=", text, re.MULTILINE):
                env_vars.setdefault(m.group(1), []).append(path)

    test_files = [p for p, r in roles.items() if r == "test"]
    docs = [p for p, r in roles.items() if r == "doc"]
    readme = [p for p in docs if PurePosixPath(p).name.lower().startswith("readme")]
    deploy = sorted({DEPLOY_FILES.get(PurePosixPath(p).name.lower(), "CI workflow" if ".github" in p else PurePosixPath(p).name)
                     for p, r in roles.items() if r == "deploy"})
    deploy_files = [p for p, r in roles.items() if r == "deploy"]
    config_files = [p for p, r in roles.items() if r == "config"]
    frontend_files = [p for p, r in roles.items() if r in ("frontend", "template")]
    backend_files = [p for p, r in roles.items() if r in ("route", "service", "model", "db", "auth", "module")
                     and lang_of.get(p) in DEEP_LANGUAGES]
    source_files = [f.path for f in files if f.language in DEEP_LANGUAGES]
    deep_langs = [l for l in lang_counter if l in DEEP_LANGUAGES]

    pii_hits = grep(PII_FIELDS, {"Python", "JavaScript", "TypeScript", "HTML"})
    has_backend = bool(backend_files) or "Flask" in frameworks or "Express" in frameworks or "Django" in frameworks or "FastAPI" in frameworks
    has_frontend = bool(frontend_files)

    na_backend = not has_backend
    inventory = {
        "project_name": _item(DETECTED, project_name),
        "languages": _item(DETECTED if lang_counter else NOT_DETECTED,
                           [{"language": l, "files": n, "loc": loc_by_lang[l]} for l, n in lang_counter.most_common()]),
        "deep_analysis_languages": _item(DETECTED if deep_langs else NOT_DETECTED, deep_langs,
                                         note=None if deep_langs else "No Python/JavaScript/TypeScript found: security scanners have limited coverage."),
        "frameworks": _item(DETECTED if frameworks else NOT_DETECTED, sorted(frameworks),
                            [e for v in frameworks.values() for e in v]),
        "package_managers": _item(DETECTED if pkg_managers else NOT_DETECTED, pkg_managers),
        "dependencies": _item(DETECTED if deps else (NOT_DETECTED if source_files else NA),
                              {"total": len(deps), "pinned": sum(d.pinned for d in deps),
                               "lockfiles": lockfiles}, sorted({d.manifest for d in deps})),
        "file_count": _item(DETECTED, {"discovered": walked.discovered, "analyzed": len(files)}),
        "source_files": _item(DETECTED if source_files else NOT_DETECTED, len(source_files), source_files),
        "configuration_files": _item(DETECTED if config_files else NOT_DETECTED, len(config_files), config_files),
        "entry_points": _item(DETECTED if entry else (UNKNOWN if source_files else NA), entry, entry),
        "routes": _item(UNKNOWN, None, note="Filled in after indexing."),
        "database_usage": _item(DETECTED if db_usage else (NOT_DETECTED if not na_backend else NA),
                                sorted(db_usage), [e for v in db_usage.values() for e in v]),
        "authentication_code": _item(DETECTED if auth_files else (NOT_DETECTED if not na_backend else NA),
                                     len(auth_files), auth_files),
        "authorization_code": _item(DETECTED if authz_files else (NOT_DETECTED if not na_backend else NA),
                                    len(authz_files), authz_files),
        "external_services": _item(DETECTED if external else NOT_DETECTED, sorted(external),
                                   [e for v in external.values() for e in v]),
        "environment_variables": _item(DETECTED if env_vars else NOT_DETECTED, sorted(env_vars),
                                       sorted({p for v in env_vars.values() for p in v})),
        "secret_candidates": _item(UNKNOWN, None, note="Filled in after scanning."),
        "structure": _item(DETECTED, {
            "frontend": has_frontend, "backend": has_backend,
            "frontend_files": len(frontend_files), "backend_files": len(backend_files)}),
        "tests": _item(DETECTED if test_files else NOT_DETECTED, len(test_files), test_files),
        "documentation": _item(DETECTED if docs else NOT_DETECTED, {"readme": bool(readme), "files": len(docs)}, docs),
        "deployment_configuration": _item(DETECTED if deploy else NOT_DETECTED, deploy, deploy_files),
    }

    profile = {
        "has_backend": has_backend,
        "has_frontend": has_frontend,
        "has_templates": any(r == "template" for r in roles.values()),
        "has_db": bool(db_usage),
        "has_auth_code": bool(auth_files),
        "has_authz_code": bool(authz_files),
        "collects_personal_data": bool(pii_hits) and (has_backend or bool(db_usage)),
        "pii_evidence": pii_hits[:8],
        "has_payments": "Stripe (payments)" in external,
        "has_external_services": bool(external),
        "has_tests": bool(test_files),
        "source_files": len(source_files),
        "test_files": len(test_files),
        "frameworks": sorted(frameworks),
        "languages": [l for l, _ in lang_counter.most_common()],
        "single_file": len(files) == 1,
    }
    profile["app_kind"] = _app_kind(profile, frameworks)
    return inventory, profile, deps, roles


def _app_kind(profile: dict, frameworks: dict) -> str:
    if profile["single_file"]:
        return "single source file"
    if not profile["has_backend"] and profile["has_frontend"]:
        if any(f in frameworks for f in ("React", "Vue", "Svelte", "Angular", "Next.js")):
            return "frontend single-page app"
        return "static website"
    if profile["has_backend"] and profile["has_templates"]:
        return "server-rendered web application"
    if profile["has_backend"] and profile["has_frontend"]:
        return "full-stack web application"
    if profile["has_backend"]:
        return "API / backend service"
    return "library or scripts"

