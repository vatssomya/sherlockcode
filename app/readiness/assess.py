"""Deployment Readiness Assessment.

An *estimate*, not a certification. Each of 15 categories is first judged
applicable / not applicable / unknown from detected application
characteristics; applicable categories get a 0–100 score built from listed
evidence items (every point added or removed is shown). The overall figure
is the weight-averaged score of applicable, evaluable categories, capped
while critical findings remain open. No LLM is involved in the number.
"""
from __future__ import annotations

import re
from pathlib import PurePosixPath

from app import db
from app.ingest.workspace import read_text, src_dir

APPLICABLE, NA, UNKNOWN = "applicable", "not_applicable", "unknown"
REQUIRED, RECOMMENDED, OPTIONAL, NOT_APPLICABLE, UNKNOWN_REC, PRESENT = (
    "REQUIRED", "RECOMMENDED", "OPTIONAL", "NOT APPLICABLE", "UNKNOWN", "PRESENT")

CATEGORIES = [
    ("security", "Security", 3.0), ("authentication", "Authentication", 2.0),
    ("authorization", "Authorization", 2.0), ("secrets", "Secrets Management", 2.0),
    ("configuration", "Configuration", 1.5), ("dependencies", "Dependency Health", 1.5),
    ("input_validation", "Input Validation", 1.5), ("error_handling", "Error Handling", 1.0),
    ("testing", "Testing", 1.0), ("privacy", "Privacy / Data Handling", 1.0),
    ("production_config", "Production Configuration", 1.0), ("deployment", "Deployment Configuration", 1.0),
    ("documentation", "Documentation", 0.5), ("frontend", "Frontend Readiness", 0.5),
    ("observability", "Observability / Logging", 0.5),
]
SEV_PENALTY = {"critical": 25, "high": 12, "medium": 5, "low": 1.5, "info": 0}
VALIDATION_LIBS = re.compile(r"\b(pydantic|marshmallow|wtforms|flask_wtf|cerberus|voluptuous|jsonschema|"
                             r"joi|zod|yup|express-validator|celebrate|ajv|class-validator)\b", re.I)
PROD_SERVERS = {"gunicorn", "waitress", "uvicorn", "hypercorn", "daphne", "pm2", "mod_wsgi"}
STRONG_HASH = re.compile(r"bcrypt|argon2|scrypt|generate_password_hash|pbkdf2|passlib|make_password", re.I)
LOGGING = re.compile(r"\bimport logging\b|getLogger\(|\bwinston\b|\bpino\b|\bmorgan\b|\bbunyan\b|loguru|structlog", re.I)
LOG_CONFIG = re.compile(r"basicConfig\(|dictConfig\(|fileConfig\(|createLogger\(|setLevel\(", re.I)
ERROR_LOG = re.compile(r"logger\.(exception|error)\(|logging\.(exception|error)\(|console\.error\(|log\.error\(", re.I)
PII_LOG = re.compile(r"(log(ger|ging)?\.(info|debug|warning|error)|console\.log|print)\([^)\n]*\b(password|passwd|card|ssn|aadhaar)", re.I)
ERROR_HANDLER = re.compile(r"errorhandler\(|exception_handler\(|app\.use\(\s*(function\s*)?\(\s*err\s*,|handler500|handle_exception", re.I)


class Ctx:
    def __init__(self, project_id: int):
        self.pid = project_id
        p = db.row_dict(db.one("SELECT * FROM projects WHERE id=?", (project_id,)), ["inventory_json", "profile_json"])
        self.project = p
        self.inv = p.get("inventory_json") or {}
        self.profile = p.get("profile_json") or {}
        self.findings = [dict(r) for r in db.query(
            "SELECT * FROM findings WHERE project_id=? AND status='open' AND category!='prompt_injection'",
            (project_id,))]
        self.routes = [db.row_dict(r, ["params_json"]) for r in db.query("SELECT * FROM routes WHERE project_id=?",
                                                                          (project_id,))]
        self.deps = [dict(r) for r in db.query("SELECT * FROM dependencies WHERE project_id=?", (project_id,))]
        self.files = [dict(r) for r in db.query("SELECT path, language, role, loc FROM files WHERE project_id=? "
                                                "AND analyzed=1", (project_id,))]
        self.all_paths = [r["path"] for r in db.query("SELECT path FROM files WHERE project_id=?", (project_id,))]
        self.root = src_dir(project_id)
        self._text = {}

    def text(self, path):
        if path not in self._text:
            try:
                self._text[path] = read_text(self.root, path)
            except (OSError, ValueError):
                self._text[path] = ""
        return self._text[path]

    def code_files(self):
        return [f["path"] for f in self.files if f["language"] in ("Python", "JavaScript", "TypeScript")
                and f["role"] != "test"]

    def grep(self, rx, paths=None) -> list[str]:
        return [p for p in (paths if paths is not None else self.code_files()) if rx.search(self.text(p))]

    def of(self, category, *, weight_fp=True):
        out = [f for f in self.findings if f["category"] == category]
        return out

    def penalty(self, findings) -> tuple[float, list[dict]]:
        total, ev = 0.0, []
        for f in findings:
            pen = SEV_PENALTY.get(f["severity"], 0)
            if f.get("ai_verdict") == "likely_false_positive":
                pen /= 2
            total += pen
            ev.append({"text": f"[{f['severity']}] {f['title']} ({f['file']}:{f['line_start']})",
                       "effect": -round(pen, 1), "finding_id": f["id"]})
        return total, ev


def _clamp(x):
    return max(0.0, min(100.0, round(x, 1)))


def _result(app, score=None, reason="", evidence=None, rec=None):
    return {"applicability": app, "score": None if score is None else _clamp(score), "reason": reason,
            "evidence": evidence or [], "recommendation": rec}


# ---- category evaluators -----------------------------------------------------------------
def security(c: Ctx):
    if not c.code_files():
        return _result(UNKNOWN, reason="No Python/JavaScript/TypeScript source to analyse.")
    pen, ev = c.penalty(c.findings)
    score = 100 * 60 / (60 + pen)
    reason = (f"score = 100 × 60 / (60 + P), where P = {pen:.1f} is the severity-weighted sum over {len(c.findings)} "
              f"open findings (critical 25, high 12, medium 5, low 1.5; AI-flagged likely false positives count "
              f"half). The curve keeps improvements visible even when many findings remain.")
    if not c.findings:
        ev = [{"text": "No open findings from the scanners that ran", "effect": 0}]
    return _result(APPLICABLE, score, reason, ev)


def _user_resources(c: Ctx) -> bool:
    from app.indexer.common import USER_RESOURCE_RE, id_params
    return any(USER_RESOURCE_RE.search(r["path"]) for r in c.routes) or \
        any(id_params((r.get("params_json") or {}).get("path", [])) for r in c.routes)


def authentication(c: Ctx):
    if not c.profile.get("has_backend"):
        return _result(NA, reason="No server-side code detected (static or client-only project).",
                       rec={"level": NOT_APPLICABLE, "text": "Authentication is not required based on the "
                            "detected application characteristics (no backend)."})
    if not c.routes:
        return _result(UNKNOWN, reason="Backend code found but no HTTP routes were detected, so access to "
                                       "resources cannot be assessed.")
    needs = _user_resources(c) or c.profile.get("collects_personal_data") or c.profile.get("has_auth_code")
    if not needs:
        return _result(NA, reason="No user-specific resources or personal data detected.",
                       rec={"level": OPTIONAL, "text": "Authentication does not appear necessary for the "
                            "detected features; add it only if you introduce user accounts."})
    score, ev = 100.0, []
    has_auth = c.profile.get("has_auth_code") or any(r["auth"] == "required" for r in c.routes)
    if not has_auth:
        score = 20
        ev.append({"text": "Application exposes user-specific resources or collects personal data, "
                           "but no authentication code was detected", "effect": -80})
    else:
        protected = sum(1 for r in c.routes if r["auth"] == "required")
        ev.append({"text": f"{protected} of {len(c.routes)} routes require authentication", "effect": 0})
    unauth = [f for f in c.of("access_control") if "without authentication" in f["title"]]
    p, e = c.penalty(unauth)
    score -= p * 1.5
    ev += e
    weak = c.of("weak_credentials")
    if weak:
        score -= 15 * len(weak)
        ev += [{"text": f"Default/weak credential: {f['file']}:{f['line_start']}", "effect": -15, "finding_id": f["id"]}
               for f in weak]
    weak_hash = [f for f in c.of("weak_crypto") if "password" in f["title"].lower()]
    if weak_hash:
        score -= 20
        ev.append({"text": "Passwords hashed with a fast, broken algorithm", "effect": -20})
    rl = c.of("rate_limiting")
    if rl:
        score -= 8 * len(rl)
        ev.append({"text": f"{len(rl)} credential endpoint(s) without rate limiting", "effect": -8 * len(rl)})
    rec = None
    if not has_auth:
        rec = {"level": REQUIRED, "text": "Authentication appears necessary because the application exposes "
                                          "user-specific resources or collects personal data."}
    return _result(APPLICABLE, score, "Starts at 100; deductions for unauthenticated sensitive endpoints, "
                                      "default credentials, weak password hashing and missing rate limits.", ev, rec)


def authorization(c: Ctx):
    from app.indexer.common import id_params
    id_routes = [r for r in c.routes if id_params((r.get("params_json") or {}).get("path", []))]
    if not c.routes:
        return _result(UNKNOWN if c.profile.get("has_backend") else NA,
                       reason="No routes detected." if c.profile.get("has_backend") else "No backend.")
    if not id_routes:
        return _result(NA, reason="No routes take object identifiers, so per-object authorization does not apply.")
    missing = [r for r in id_routes if r["authz"] == "missing"]
    checked = [r for r in id_routes if r["authz"] == "checked"]
    ev = [{"text": f"{r['method']} {r['path']}: ownership check found", "effect": 0} for r in checked]
    ev += [{"text": f"{r['method']} {r['path']}: no ownership check (possible IDOR)", "effect": -30} for r in missing]
    score = 100 - 30 * len(missing)
    unknown = [r for r in id_routes if r["authz"] == "unknown"]
    if unknown:
        ev.append({"text": f"{len(unknown)} route(s) could not be assessed statically", "effect": -5 * len(unknown)})
        score -= 5 * len(unknown)
    return _result(APPLICABLE, score, f"{len(id_routes)} routes take an object identifier; each without an "
                                      f"ownership/role check costs 30 points.", ev)


def secrets(c: Ctx):
    if not c.files:
        return _result(UNKNOWN)
    found = c.of("secrets")
    pen = sum(40 if f["severity"] == "critical" else 25 if f["severity"] == "high" else 10 for f in found)
    ev = [{"text": f"[{f['severity']}] {f['title']} ({f['file']}:{f['line_start']})",
           "effect": -(40 if f['severity'] == 'critical' else 25 if f['severity'] == 'high' else 10),
           "finding_id": f["id"]} for f in found]
    env_vars = (c.inv.get("environment_variables") or {}).get("value") or []
    bonus = 0
    if env_vars:
        ev.append({"text": f"{len(env_vars)} environment variables used for configuration", "effect": 0})
    if any(PurePosixPath(p).name.lower() in (".env.example", ".env.sample", ".env.template") for p in c.all_paths):
        ev.append({"text": ".env.example documents required settings", "effect": +5})
        bonus += 5
    gi = next((p for p in c.all_paths if PurePosixPath(p).name == ".gitignore"), None)
    if gi and re.search(r"^\.env\b", c.text(gi), re.M):
        ev.append({"text": ".gitignore excludes .env files", "effect": +5})
        bonus += 5
    elif any(PurePosixPath(p).name.lower().startswith(".env") for p in c.all_paths):
        ev.append({"text": ".env file present and not git-ignored", "effect": -10})
        bonus -= 10
    if not found:
        ev.insert(0, {"text": "No hardcoded secrets detected", "effect": 0})
    return _result(APPLICABLE, 100 - pen + bonus, "Hardcoded secrets: critical −40, high −25, other −10; "
                                                  "small adjustments for environment-file hygiene.", ev)


def configuration(c: Ctx):
    if not c.code_files() and not any(f["language"] == "Env" for f in c.files):
        return _result(UNKNOWN)
    found = c.of("insecure_config")
    pen = sum({"critical": 40, "high": 30, "medium": 15}.get(f["severity"], 5) for f in found)
    ev = [{"text": f"[{f['severity']}] {f['title']} ({f['file']}:{f['line_start']})",
           "effect": -{"critical": 40, "high": 30, "medium": 15}.get(f["severity"], 5), "finding_id": f["id"]}
          for f in found] or [{"text": "No insecure configuration detected", "effect": 0}]
    return _result(APPLICABLE, 100 - pen, "Insecure settings: high −30, medium −15, low −5.", ev)


def dependencies(c: Ctx):
    if not c.deps:
        if c.code_files():
            return _result(UNKNOWN, reason="No dependency manifest found, so dependency health cannot be assessed.",
                           rec={"level": RECOMMENDED, "text": "Add a requirements.txt / package.json listing "
                                                              "dependencies with pinned versions."})
        return _result(NA, reason="No dependencies.")
    vulns = c.of("vulnerable_dependency")
    pen = sum({"critical": 25, "high": 15, "medium": 8}.get(f["severity"], 3) for f in vulns)
    ev = [{"text": f"[{f['severity']}] {f['title']}", "effect": -{"critical": 25, "high": 15, "medium": 8}.get(f["severity"], 3),
           "finding_id": f["id"]} for f in vulns]
    runtime = [d for d in c.deps if not d["dev"]]
    unpinned = [d for d in runtime if not d["pinned"]]
    if runtime:
        up = round(20 * len(unpinned) / len(runtime), 1)
        if up:
            ev.append({"text": f"{len(unpinned)} of {len(runtime)} dependencies not pinned to an exact version", "effect": -up})
        pen += up
    npm_manifests = {d["manifest"] for d in c.deps if d["ecosystem"] == "npm"}
    locks = (c.inv.get("dependencies") or {}).get("value", {}).get("lockfiles", []) if isinstance(
        (c.inv.get("dependencies") or {}).get("value"), dict) else []
    if npm_manifests and not any(l.endswith(("package-lock.json", "yarn.lock", "pnpm-lock.yaml")) for l in locks):
        ev.append({"text": "No npm lockfile committed", "effect": -10})
        pen += 10
    source = "bundled advisory snapshot (partial)" if not vulns or all(
        "sherlock-advisories" in (f["source_tools"] or "") for f in vulns) else "OSV"
    return _result(APPLICABLE, 100 - pen, f"Known vulnerable versions (critical −25, high −15, medium −8) plus "
                                          f"pinning hygiene. Advisory source: {source}.", ev)


def input_validation(c: Ctx):
    takes_input = [r for r in c.routes if any(k in (r.get("params_json") or {}) for k in ("query", "form", "json", "files"))
                   or (r.get("params_json") or {}).get("path")]
    if not c.routes:
        return _result(UNKNOWN if c.profile.get("has_backend") else NA, reason="No routes detected.")
    if not takes_input:
        return _result(NA, reason="No route reads user input.")
    ev = []
    libs = c.grep(VALIDATION_LIBS) or [d["name"] for d in c.deps if VALIDATION_LIBS.search(d["name"])]
    score = 90 if libs else 60
    ev.append({"text": ("Validation library in use: " + ", ".join(libs[:3])) if libs else
               "No schema/validation library detected (inputs are read directly from the request)",
               "effect": 0 if libs else -40})
    typed = [r for r in takes_input if re.search(r"<int:|<uuid:|\{\w+:int\}", r["path"])]
    if typed:
        ev.append({"text": f"{len(typed)} route(s) use typed path converters", "effect": +5})
        score += 5
    sqli = c.of("sqli")
    p, e = c.penalty(sqli)
    score -= p * 1.2
    ev += e
    return _result(APPLICABLE, score, f"{len(takes_input)} routes read user input. Base 90 with a validation "
                                      f"library, 60 without; injection findings deduct.", ev)


def error_handling(c: Ctx):
    if not c.routes:
        return _result(UNKNOWN if c.profile.get("has_backend") else NA, reason="No routes detected.")
    ev = []
    handlers = c.grep(ERROR_HANDLER)
    score = 85 if handlers else 70
    ev.append({"text": f"Central error handler found in {', '.join(handlers[:2])}" if handlers else
               "No central error handler detected", "effect": 0 if handlers else -15})
    exp = c.of("info_exposure")
    pen = 25 * len(exp)
    score -= pen
    ev += [{"text": f"[{f['severity']}] {f['title']} ({f['file']}:{f['line_start']})", "effect": -25,
            "finding_id": f["id"]} for f in exp]
    if not exp:
        score += 15
        ev.append({"text": "No internal error details returned to clients", "effect": +15})
    return _result(APPLICABLE, score, "Central handler and no leaked error details score best; each "
                                      "information-exposure finding costs 25.", ev)


def testing(c: Ctx):
    src = c.code_files()
    if not src:
        return _result(UNKNOWN)
    tests = [f["path"] for f in c.files if f["role"] == "test"]
    ratio = len(tests) / max(1, len(src))
    score = min(100, ratio * 200)
    ev = [{"text": f"{len(tests)} test files for {len(src)} source files (ratio {ratio:.2f})", "effect": 0}]
    cfg = [p for p in c.all_paths if PurePosixPath(p).name in ("pytest.ini", "conftest.py", "tox.ini",
                                                               "jest.config.js", "vitest.config.ts", "jest.config.ts")]
    if cfg:
        score = min(100, score + 10)
        ev.append({"text": f"Test configuration present ({cfg[0]})", "effect": +10})
    rec = None if tests else {"level": RECOMMENDED, "text": "Add automated tests for authentication, "
                                                            "authorization and data-changing endpoints."}
    return _result(APPLICABLE, score, "Heuristic: test-file to source-file ratio (0.5 or more scores 100). "
                                      "Tests are not executed and coverage is not measured.", ev, rec)


def privacy(c: Ctx):
    if not c.profile.get("collects_personal_data"):
        if c.profile.get("has_db"):
            return _result(UNKNOWN, reason="A database is used but no personal-data fields were detected.")
        return _result(NA, reason="No personal data collection detected.",
                       rec={"level": NOT_APPLICABLE, "text": "No privacy policy appears necessary for the detected "
                                                             "features."})
    ev, score = [], 0
    ev.append({"text": "Personal data appears to be collected (" + ", ".join(c.profile.get("pii_evidence", [])[:3]) + ")",
               "effect": 0})
    policy = [p for p in c.all_paths if "privacy" in p.lower()] + \
        [r["path"] for r in c.routes if "privacy" in r["path"].lower()]
    if policy:
        score += 35
        ev.append({"text": f"Privacy policy found ({policy[0]})", "effect": +35})
    else:
        ev.append({"text": "No privacy policy page or document detected", "effect": 0})
    weak_hash = [f for f in c.of("weak_crypto") if "password" in f["title"].lower()]
    strong = c.grep(STRONG_HASH)
    if strong and not weak_hash:
        score += 25
        ev.append({"text": "Passwords stored with a strong, salted hash", "effect": +25})
    elif weak_hash:
        ev.append({"text": "Passwords hashed with a weak algorithm", "effect": 0})
    pii_logs = c.grep(PII_LOG)
    if not pii_logs:
        score += 20
        ev.append({"text": "No logging of passwords or card data detected", "effect": +20})
    else:
        ev.append({"text": f"Sensitive values appear in log statements ({pii_logs[0]})", "effect": 0})
    deletion = [r for r in c.routes if r["method"] == "DELETE" and re.search(r"user|account|profile|me\b", r["path"], re.I)
                or re.search(r"(delete|close|remove)[-_/]?(account|profile|me)|gdpr|export[-_/]?data", r["path"], re.I)]
    if deletion:
        score += 20
        ev.append({"text": f"Account/data deletion endpoint exists ({deletion[0]['path']})", "effect": +20})
    else:
        ev.append({"text": "No account or data deletion endpoint detected", "effect": 0})
    rec = None if policy else {"level": RECOMMENDED, "text": "Consider adding a privacy policy and a way for users "
                               "to delete their data, because the application appears to collect personal "
                               "information. This is not legal advice."}
    return _result(APPLICABLE, score, "Built up from: privacy policy (35), strong password storage (25), no "
                                      "sensitive data in logs (20), deletion/export endpoint (20).", ev, rec)


def production_config(c: Ctx):
    if not c.profile.get("has_backend"):
        return _result(NA, reason="No server component.")
    ev, score = [], 0
    names = {d["name"].lower() for d in c.deps}
    procfile = [p for p in c.all_paths if PurePosixPath(p).name.lower() in ("procfile", "dockerfile")]
    server = sorted(names & PROD_SERVERS)
    proc_text = " ".join(c.text(p) for p in procfile)
    if server or re.search(r"gunicorn|waitress|uvicorn|pm2|node\s", proc_text):
        score += 30
        ev.append({"text": f"Production server configured ({', '.join(server) or procfile[0]})", "effect": +30})
    else:
        ev.append({"text": "No production server (gunicorn, waitress, uvicorn, pm2) detected", "effect": 0})
    env_vars = (c.inv.get("environment_variables") or {}).get("value") or []
    if len(env_vars) >= 2:
        score += 25
        ev.append({"text": f"Configuration read from environment ({len(env_vars)} variables)", "effect": +25})
    if not c.of("insecure_config"):
        score += 25
        ev.append({"text": "Debug/insecure settings not detected", "effect": +25})
    else:
        ev.append({"text": "Debug or insecure settings present", "effect": 0})
    key_secret = [f for f in c.of("secrets") if re.search(r"secret_key|session|jwt", f["title"], re.I)]
    if not key_secret:
        score += 20
        ev.append({"text": "Signing/session keys not hardcoded", "effect": +20})
    else:
        ev.append({"text": "Session/JWT signing key hardcoded", "effect": 0})
    return _result(APPLICABLE, score, "Production server (30), env-based config (25), debug off (25), signing "
                                      "keys outside the code (20).", ev)


def deployment(c: Ctx):
    if not c.files:
        return _result(UNKNOWN)
    ev, score = [], 0
    deploy = (c.inv.get("deployment_configuration") or {}).get("value") or []
    if deploy:
        score += 50
        ev.append({"text": "Deployment configuration: " + ", ".join(deploy), "effect": +50})
    else:
        ev.append({"text": "No Dockerfile, Procfile, compose or platform config detected", "effect": 0})
    if any(".github/workflows" in p for p in c.all_paths):
        score += 20
        ev.append({"text": "CI workflow present", "effect": +20})
    if c.deps and sum(d["pinned"] for d in c.deps) >= 0.8 * len(c.deps):
        score += 15
        ev.append({"text": "Dependencies are pinned", "effect": +15})
    readme = next((p for p in c.all_paths if PurePosixPath(p).name.lower().startswith("readme")), None)
    if readme and re.search(r"deploy|docker|production|install", c.text(readme), re.I):
        score += 15
        ev.append({"text": "README describes installation/deployment", "effect": +15})
    rec = None if deploy else {"level": RECOMMENDED, "text": "Add deployment configuration (e.g. a Dockerfile or "
                                                             "Procfile) so the app runs the same way everywhere."}
    return _result(APPLICABLE, score, "Deploy config (50), CI (20), pinned dependencies (15), documented "
                                      "deployment (15).", ev, rec)


def documentation(c: Ctx):
    readme = next((p for p in c.all_paths if PurePosixPath(p).name.lower().startswith("readme")), None)
    if not readme:
        return _result(APPLICABLE, 0, "No README found.", [{"text": "No README", "effect": 0}],
                       {"level": RECOMMENDED, "text": "Add a README with purpose, setup, configuration and usage."})
    t = c.text(readme)
    score, ev = 40, [{"text": f"README present ({readme})", "effect": +40}]
    if len(t) > 500:
        score += 20
        ev.append({"text": "README has substantial content", "effect": +20})
    if re.search(r"install|setup|getting started|run", t, re.I):
        score += 20
        ev.append({"text": "Setup/run instructions", "effect": +20})
    if re.search(r"environment|\.env|config", t, re.I):
        score += 20
        ev.append({"text": "Configuration documented", "effect": +20})
    return _result(APPLICABLE, score, "README presence (40), depth (20), setup (20), configuration (20).", ev)


def _html_files(c: Ctx):
    return [f["path"] for f in c.files if f["language"] == "HTML"]


def frontend(c: Ctx):
    html = _html_files(c)
    jsx = [f["path"] for f in c.files if f["role"] == "frontend" and f["language"] in ("JavaScript", "TypeScript", "Vue", "Svelte")]
    if not html and not jsx:
        return _result(NA, reason="No user-facing frontend detected.")
    if not html:
        return _result(UNKNOWN, reason="Frontend is generated by JavaScript components; static HTML checks "
                                       "cannot be applied.")
    texts = {p: c.text(p) for p in html}
    full_pages = [p for p, t in texts.items() if re.search(r"<html|<!doctype", t, re.I)] or html
    ev, score = [], 0
    vp = [p for p in full_pages if re.search(r"<meta[^>]+name=[\"']viewport", texts[p], re.I)]
    s = 25 * len(vp) / len(full_pages)
    score += s
    ev.append({"text": f"Responsive viewport meta tag on {len(vp)}/{len(full_pages)} pages", "effect": round(s, 1)})
    lang = [p for p in full_pages if re.search(r"<html[^>]+lang=", texts[p], re.I)]
    s = 15 * len(lang) / len(full_pages)
    score += s
    ev.append({"text": f"Page language declared on {len(lang)}/{len(full_pages)} pages", "effect": round(s, 1)})
    title = [p for p in full_pages if re.search(r"<title>[^<]+</title>", texts[p], re.I)]
    s = 15 * len(title) / len(full_pages)
    score += s
    ev.append({"text": f"Title on {len(title)}/{len(full_pages)} pages", "effect": round(s, 1)})
    imgs = sum(len(re.findall(r"<img\b", t, re.I)) for t in texts.values())
    alts = sum(len(re.findall(r"<img\b[^>]*\balt=", t, re.I)) for t in texts.values())
    s = 20 * (alts / imgs) if imgs else 20
    score += s
    ev.append({"text": f"Images with alt text: {alts}/{imgs}" if imgs else "No images without alt text", "effect": round(s, 1)})
    inputs = sum(len(re.findall(r"<input\b(?![^>]*type=[\"']?(hidden|submit|button))", t, re.I)) for t in texts.values())
    labelled = sum(len(re.findall(r"<label\b", t, re.I)) + len(re.findall(r"aria-label=", t, re.I)) for t in texts.values())
    s = 15 * min(1, labelled / inputs) if inputs else 15
    score += s
    ev.append({"text": f"Form inputs with labels: {min(labelled, inputs)}/{inputs}" if inputs else "No unlabeled form inputs",
               "effect": round(s, 1)})
    fe_js = [f["path"] for f in c.files if f["role"] in ("frontend",) and f["language"] in ("JavaScript", "TypeScript")]
    fetches = sum(len(re.findall(r"\bfetch\(|axios\.", c.text(p))) for p in fe_js)
    handled = sum(len(re.findall(r"\.catch\(|\bcatch\s*\(|try\s*\{", c.text(p))) for p in fe_js)
    s = 10 if fetches == 0 or handled >= fetches else 10 * handled / fetches
    score += s
    ev.append({"text": f"Network calls with error handling: {min(handled, fetches)}/{fetches}" if fetches else
               "No client network calls", "effect": round(s, 1)})
    return _result(APPLICABLE, score, "Static HTML/JS checks: viewport (25), language (15), titles (15), alt text "
                                      "(20), labelled inputs (15), handled network errors (10).", ev)


def observability(c: Ctx):
    if not c.profile.get("has_backend"):
        return _result(NA, reason="No server component.")
    ev, score = [], 0
    use = c.grep(LOGGING)
    if use:
        score += 50
        ev.append({"text": f"Logging used in {len(use)} file(s)", "effect": +50})
    else:
        ev.append({"text": "No logging library usage detected", "effect": 0})
    if c.grep(LOG_CONFIG):
        score += 20
        ev.append({"text": "Logging is configured (levels/handlers)", "effect": +20})
    if c.grep(ERROR_LOG):
        score += 30
        ev.append({"text": "Errors are logged", "effect": +30})
    else:
        ev.append({"text": "Errors are not logged anywhere detectable", "effect": 0})
    return _result(APPLICABLE, score, "Logging in use (50), configured (20), errors logged (30).", ev)


EVALUATORS = {"security": security, "authentication": authentication, "authorization": authorization,
              "secrets": secrets, "configuration": configuration, "dependencies": dependencies,
              "input_validation": input_validation, "error_handling": error_handling, "testing": testing,
              "privacy": privacy, "production_config": production_config, "deployment": deployment,
              "documentation": documentation, "frontend": frontend, "observability": observability}


def label_for(score: float) -> str:
    if score >= 85:
        return "Largely Ready"
    if score >= 70:
        return "Needs Improvement"
    if score >= 50:
        return "Significant Gaps"
    return "Not Ready"


def assess_project(project_id: int) -> dict:
    c = Ctx(project_id)
    cats = []
    for key, name, weight in CATEGORIES:
        r = EVALUATORS[key](c)
        r.update(key=key, name=name, weight=weight)
        cats.append(r)
    scored = [x for x in cats if x["applicability"] == APPLICABLE and x["score"] is not None]
    total_w = sum(x["weight"] for x in scored)
    raw = round(sum(x["score"] * x["weight"] for x in scored) / total_w, 1) if total_w else 0.0
    criticals = [f for f in c.findings if f["severity"] == "critical" and f.get("ai_verdict") != "likely_false_positive"]
    overall, cap_reason = raw, None
    if criticals and raw > 59:
        overall = 59.0
        cap_reason = f"Capped at 59% because {len(criticals)} critical finding(s) remain open."
    label = label_for(overall)

    blockers = sorted([f for f in c.findings if f["severity"] in ("critical", "high")
                       and f.get("ai_verdict") != "likely_false_positive"], key=lambda f: -f["priority"])
    blocker_list = [{"finding_id": f["id"], "title": f["title"], "severity": f["severity"],
                     "location": f"{f['file']}:{f['line_start']}"} for f in blockers[:8]]
    for x in cats:
        if (x.get("recommendation") or {}).get("level") == REQUIRED:
            blocker_list.append({"finding_id": None, "title": x["recommendation"]["text"], "severity": "required",
                                 "location": x["name"]})
    roadmap = _roadmap(c, cats, blockers)
    features = _features(c, cats)
    limitations = [
        "Static assessment of the source code only: infrastructure, hosting, network and runtime behaviour "
        "are not observed.",
        "Tests were not executed; testing is estimated from test files present.",
        "Scores are heuristic estimates of readiness, not a certification of production safety.",
        "Legal or compliance requirements (privacy law, PCI DSS, etc.) are not assessed; privacy items are "
        "suggestions only.",
        "Dependency advisories come from the source shown on the Dependency Health card; a bundled snapshot "
        "is partial.",
    ]
    job = db.one("SELECT coverage_json FROM analysis_jobs WHERE project_id=? ORDER BY id DESC LIMIT 1", (project_id,))
    cov = db.loads(job["coverage_json"], {}) if job else {}
    if cov and cov.get("skipped"):
        limitations.append(f"Coverage: {cov['analyzed']} of {cov['discovered']} files were analysed "
                           f"({cov['skipped']} skipped).")
    aid = db.insert("readiness_assessments", {
        "project_id": project_id, "overall": overall, "raw_overall": raw, "label": label, "cap_reason": cap_reason,
        "profile_json": db.dumps(c.profile), "blockers_json": db.dumps(blocker_list),
        "roadmap_json": db.dumps(roadmap), "features_json": db.dumps(features),
        "limitations_json": db.dumps(limitations)})
    for x in cats:
        db.insert("readiness_categories", {
            "assessment_id": aid, "key": x["key"], "name": x["name"], "applicability": x["applicability"],
            "score": x["score"], "weight": x["weight"], "reason": x["reason"],
            "evidence_json": db.dumps({"items": x["evidence"], "recommendation": x.get("recommendation")})})
    return {"id": aid, "overall": overall, "raw": raw, "label": label, "cap_reason": cap_reason,
            "categories": cats, "blockers": blocker_list, "roadmap": roadmap, "features": features}


ROADMAP_TEXT = {
    "secrets": "Remove hardcoded secrets, load them from environment variables and rotate the exposed values",
    "weak_credentials": "Remove default accounts/passwords and require strong credentials set at deploy time",
    "sqli": "Replace string-built SQL with parameterised queries",
    "access_control": "Add authentication and ownership checks to the flagged endpoints",
    "rate_limiting": "Add rate limiting to login, registration and password-reset endpoints",
    "info_exposure": "Return generic error messages and log details server-side",
    "weak_crypto": "Hash passwords with bcrypt/argon2 and generate tokens with a CSPRNG",
    "insecure_config": "Disable debug mode and drive security settings from the environment",
    "vulnerable_dependency": "Upgrade vulnerable dependencies to patched versions and pin them",
}


def _roadmap(c: Ctx, cats: list[dict], blockers: list[dict]) -> dict:
    high, medium, ux, seen = [], [], [], set()
    for f in blockers:
        if f["category"] in seen:
            continue
        seen.add(f["category"])
        locs = [x for x in blockers if x["category"] == f["category"]]
        high.append({"text": ROADMAP_TEXT.get(f["category"], f["title"]),
                     "detail": ", ".join(sorted({f"{x['file']}:{x['line_start']}" for x in locs})[:4]),
                     "finding_ids": [x["id"] for x in locs][:10]})
    for x in cats:
        rec = x.get("recommendation") or {}
        if rec.get("level") == REQUIRED:
            high.append({"text": rec["text"], "detail": x["name"], "finding_ids": []})
    for x in sorted(cats, key=lambda x: (x["score"] if x["score"] is not None else 101)):
        if x["applicability"] != APPLICABLE or x["score"] is None or x["score"] >= 70 or x["key"] in ("security", "frontend"):
            continue
        rec = x.get("recommendation") or {}
        text = rec.get("text") or {
            "testing": "Add automated tests for critical paths",
            "error_handling": "Add a central error handler and stop leaking internal errors",
            "dependencies": "Fix vulnerable dependencies and pin versions with a lockfile",
            "production_config": "Run behind a production server (gunicorn/waitress/pm2) with env-based config",
            "deployment": "Add deployment configuration (Dockerfile/Procfile) and CI",
            "observability": "Add structured logging, including error logging",
            "documentation": "Expand the README with setup, configuration and usage",
            "privacy": "Review privacy and data handling (policy, deletion, secure storage)",
            "input_validation": "Validate request input with a schema library",
            "configuration": "Harden configuration for production",
            "authentication": "Strengthen authentication (no defaults, strong hashing, rate limits)",
            "authorization": "Add per-object ownership checks",
            "secrets": "Move secrets out of the code",
        }.get(x["key"], f"Improve {x['name'].lower()}")
        medium.append({"text": text, "detail": f"{x['name']}: {x['score']:.0f}%", "finding_ids": []})
    fe = next((x for x in cats if x["key"] == "frontend"), None)
    if fe and fe["applicability"] == APPLICABLE:
        checks = {"viewport": "Add a responsive viewport meta tag so pages work on phones",
                  "language": "Declare the page language (<html lang=…>) for screen readers",
                  "Title": "Give every page a descriptive <title>",
                  "alt": "Add alt text to images",
                  "labels": "Label every form input (accessibility)",
                  "error handling": "Show loading and error states for network requests"}
        for e in fe["evidence"]:
            m = re.search(r"(\d+)/(\d+)", e["text"])
            if m and int(m.group(1)) < int(m.group(2)):
                for k, t in checks.items():
                    if k.lower() in e["text"].lower():
                        ux.append({"text": t, "detail": e["text"], "finding_ids": []})
    return {"high": high[:10], "medium": medium[:8], "ux": ux[:6]}


def _features(c: Ctx, cats: list[dict]) -> list[dict]:
    p = c.profile
    out = []
    has_auth = p.get("has_auth_code") or any(r["auth"] == "required" for r in c.routes)
    user_res = _user_resources(c) if c.routes else False
    if not p.get("has_backend"):
        out.append({"feature": "Sign in / Sign up", "status": NOT_APPLICABLE,
                    "reason": "Static or client-only project; accounts would need a backend."})
    elif has_auth:
        out.append({"feature": "Sign in / Sign up", "status": PRESENT, "reason": "Authentication code was detected."})
    elif user_res or p.get("collects_personal_data"):
        out.append({"feature": "Sign in / Sign up", "status": REQUIRED,
                    "reason": "The app exposes user-specific resources or collects personal data without accounts."})
    else:
        out.append({"feature": "Sign in / Sign up", "status": OPTIONAL,
                    "reason": "No user-specific data detected; add accounts only if the product needs them."})
    if has_auth:
        prof = any(re.search(r"profile|account|/me\b|settings", r["path"], re.I) for r in c.routes)
        out.append({"feature": "User profile / account settings", "status": PRESENT if prof else OPTIONAL,
                    "reason": "Profile/account routes detected." if prof else
                    "Users have accounts but no profile or settings endpoint was found."})
    priv = next(x for x in cats if x["key"] == "privacy")
    if priv["applicability"] == APPLICABLE:
        has_policy = any("Privacy policy found" in e["text"] for e in priv["evidence"])
        out.append({"feature": "Privacy policy", "status": PRESENT if has_policy else RECOMMENDED,
                    "reason": "Found in the project." if has_policy else
                    "Recommended because the application appears to collect personal information."})
        has_del = any("deletion endpoint exists" in e["text"] for e in priv["evidence"])
        out.append({"feature": "Account / data deletion", "status": PRESENT if has_del else RECOMMENDED,
                    "reason": "Endpoint detected." if has_del else "Users cannot remove their data."})
    else:
        out.append({"feature": "Privacy policy", "status": NOT_APPLICABLE if priv["applicability"] == NA else UNKNOWN_REC,
                    "reason": priv["reason"]})
    dep = next(x for x in cats if x["key"] == "deployment")
    out.append({"feature": "Deployment configuration",
                "status": PRESENT if dep["score"] and dep["score"] >= 50 else RECOMMENDED,
                "reason": "; ".join(e["text"] for e in dep["evidence"][:2])})
    if p.get("has_frontend"):
        help_page = any(re.search(r"help|about|faq|docs|onboard", x, re.I) for x in c.all_paths)
        out.append({"feature": "Onboarding / help page", "status": PRESENT if help_page else OPTIONAL,
                    "reason": "Help/about content found." if help_page else "No help, about or onboarding page found."})
    if p.get("has_payments"):
        out.append({"feature": "Payment webhook signature verification", "status": UNKNOWN_REC,
                    "reason": "Payments detected; verify webhook signatures are checked (not statically assessed)."})
    return out


def latest_assessment(project_id: int) -> dict | None:
    a = db.row_dict(db.one("SELECT * FROM readiness_assessments WHERE project_id=? ORDER BY id DESC LIMIT 1",
                           (project_id,)), ["profile_json", "blockers_json", "roadmap_json", "features_json",
                                            "limitations_json"])
    if not a:
        return None
    cats = []
    for r in db.query("SELECT * FROM readiness_categories WHERE assessment_id=? ORDER BY id", (a["id"],)):
        d = dict(r)
        ev = db.loads(d.pop("evidence_json"), {}) or {}
        d["evidence"] = ev.get("items", [])
        d["recommendation"] = ev.get("recommendation")
        cats.append(d)
    a["categories"] = cats
    return a
