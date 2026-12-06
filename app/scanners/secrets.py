"""Hardcoded secrets / exposed API keys (CWE-798) and default / weak
credentials (CWE-1392, CWE-521).

Secret values are never stored or shown in full — evidence keeps a masked
form (first 4 characters + length).
"""
from __future__ import annotations

import ast
import math
import re
from pathlib import PurePosixPath

from app.scanners.base import RawFinding, ScanContext, Scanner, mask_secret, redact_line

PROVIDER_PATTERNS = [
    ("aws-access-key", "AWS access key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "critical"),
    ("anthropic-key", "Anthropic API key", r"\bsk-ant-[A-Za-z0-9_-]{20,}", "critical"),
    ("openai-key", "OpenAI-style API key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b", "critical"),
    ("stripe-live", "Stripe live secret key", r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b", "critical"),
    ("stripe-test", "Stripe test secret key", r"\b(?:sk|rk)_test_[A-Za-z0-9]{16,}\b", "medium"),
    ("github-token", "GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b", "critical"),
    ("google-api-key", "Google API key", r"\bAIza[0-9A-Za-z_-]{30,}", "high"),
    ("slack-token", "Slack token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}", "high"),
    ("private-key", "Private key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----", "critical"),
    ("jwt-literal", "Hardcoded JWT", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "high"),
    ("db-url-password", "Database URL with embedded password",
     r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s'\"/@]+:[^@\s'\"]+@", "high"),
]
SECRET_NAME = re.compile(r"(secret|api_?key|apikey|token|auth_?key|private_?key|access_?key|client_?secret|"
                         r"jwt|signing_?key|encryption_?key|credentials?)", re.I)
PASSWORD_NAME = re.compile(r"(pass(word|wd|phrase)?|pwd)", re.I)
GENERIC_ASSIGN = re.compile(
    r"""(?P<name>[A-Za-z_][A-Za-z0-9_.$]*)['"]?\s*(?::|=|:=|=>)\s*(?P<q>['"`])(?P<val>[^'"`\n]{4,300})(?P=q)""")
PLACEHOLDER = re.compile(
    r"(changeme|change[-_ ]?me|your[-_ ]|example|xxx+|<[^>]*>|\$\{|%\(|\{\{|placeholder|dummy|sample|"
    r"^todo|replace|insert[-_ ]|^none$|^null$|^true$|^false$|^\*+$|^\.+$|redacted|^test$|^secret$|"
    r"^password$|^(api[-_ ]?)?key$|^token$|^https?://|^/|^\w+\.(html|js|py|css|png)$)", re.I)
# names that describe a field/setting rather than hold a credential (PASSWORD_FIELD, PASSWORD_MIN_LENGTH)
DESCRIPTOR_NAME = re.compile(r"(field|name|param|label|column|header|attr|placeholder|prefix|regex|pattern|"
                             r"type|policy|min|max|length|len|hint|message|msg|url|route|path|key_?name|input)", re.I)
ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")  # a variable *name*, not a value (case-sensitive)
WEAK_PASSWORDS = {
    "password", "passw0rd", "password1", "password123", "123456", "12345678", "123456789", "admin",
    "admin123", "administrator", "root", "toor", "letmein", "qwerty", "welcome", "changeme", "secret",
    "test", "test123", "guest", "default", "pass", "1234", "0000", "abc123", "iloveyou", "demo",
    "pass123", "user", "user123", "qwerty123", "111111", "000000", "p@ssw0rd", "Password1",
}
CLIENT_ENV_PREFIX = re.compile(r"\b(VITE_|NEXT_PUBLIC_|REACT_APP_|EXPO_PUBLIC_|NUXT_PUBLIC_|PUBLIC_)")


def entropy(s: str) -> float:
    if not s:
        return 0.0
    probs = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in probs)


def _is_env_file(path: str) -> bool:
    name = PurePosixPath(path).name.lower()
    return name.startswith(".env") and not any(x in name for x in ("example", "sample", "template", "dist"))


class SecretScanner(Scanner):
    name = "sherlock-secrets"
    label = "Sherlock secrets & credentials scanner"

    def run(self, ctx: ScanContext) -> list[RawFinding]:
        out: list[RawFinding] = []
        for f in ctx.files:
            path = f["path"]
            if f["language"] in ("Markdown", "reStructuredText") or f["role"] == "doc":
                continue
            if _is_env_file(path):
                out += self._env_file(ctx, path)
                continue
            out += self._scan_text(ctx, path)
            if f["language"] == "Python":
                out += self._python_credentials(ctx, path)
        return out

    # ---- generic text scan (all languages) ---------------------------------------
    def _scan_text(self, ctx: ScanContext, path: str) -> list[RawFinding]:
        out = []
        test = ctx.is_test(path)
        client = ctx.is_client_side(path)
        seen_lines = set()
        for i, line in enumerate(ctx.lines(path), 1):
            if len(line) > 2000:
                continue
            for rule, label, pat, sev in PROVIDER_PATTERNS:
                m = re.search(pat, line)
                if not m:
                    continue
                value = m.group(0)
                if re.search(r"(example|xxxx|your[-_]|placeholder|redacted)", value, re.I) and rule != "private-key":
                    continue
                severity = "low" if test else sev
                title = f"{label} hardcoded" + (" in client-side code" if client else "")
                if client and severity in ("medium", "low") and not test:
                    severity = "high"
                out.append(self._f(ctx, path, i, "secrets", title, severity, "high", rule,
                                   f"A {label} appears in the source{' that is shipped to browsers' if client else ''}"
                                   f" ({mask_secret(value)}). Anyone with access to the code can use it.",
                                   {"masked": mask_secret(value), "provider": label, "client_side": client}))
                seen_lines.add(i)
                break
            if i in seen_lines:
                continue
            m = GENERIC_ASSIGN.search(line)
            if not m:
                continue
            name, value = m.group("name").split(".")[-1], m.group("val")
            if re.search(r"(os\.environ|getenv|process\.env|import\.meta\.env|config\[|settings\.)", line) \
                    and value.isupper():
                continue
            if PLACEHOLDER.search(value) or ENV_NAME.match(value) or len(value) < 6 \
                    or " " in value.strip() and len(value) < 30:
                continue
            if PASSWORD_NAME.search(name) and not SECRET_NAME.search(name):
                continue  # handled by the credentials checks
            if not SECRET_NAME.search(name):
                continue
            if re.fullmatch(r"[\w-]*(header|name|field|type|url|path|prefix|_id|id|len|length|expires?|algorithm|alg)", name, re.I):
                continue
            env_default = bool(re.search(r"(os\.environ\.get|getenv|process\.env\.\w+\s*\|\|)", line))
            ent = entropy(value)
            conf = "high" if ent >= 3.5 or len(value) >= 20 else "medium"
            severity = "low" if test else ("medium" if env_default else "high")
            client_env = bool(CLIENT_ENV_PREFIX.search(line))
            if (client or client_env) and not test:
                severity = "high"
            title = ("Hardcoded fallback secret" if env_default else "Hardcoded secret") + \
                    (" in client-side code" if client or client_env else "") + f": {name}"
            msg = (f"`{name}` is set to a literal value ({mask_secret(value)})"
                   + (" as the default when the environment variable is missing" if env_default else "")
                   + (". Client-side code is visible to every visitor" if client or client_env else "")
                   + ". Secrets in source code leak through repositories, builds and logs.")
            out.append(self._f(ctx, path, i, "secrets", title, severity, conf, "generic-secret-assignment", msg,
                               {"masked": mask_secret(value), "name": name, "entropy": round(ent, 2),
                                "client_side": client or client_env}))
            # weak values used as secrets (e.g. JWT_SECRET = "supersecretjwt")
        for i, line in enumerate(ctx.lines(path), 1):
            for m in re.finditer(r"(?i)(password|passwd|pwd)\w*['\"]?\s*(===?|!==?)\s*['\"]([^'\"]{1,40})['\"]", line):
                out.append(self._weak(ctx, path, i, m.group(3), "hardcoded password comparison"))
            for m in re.finditer(r"(?i)['\"]([^'\"]{1,40})['\"]\s*(===?|!==?)\s*\w*(password|passwd|pwd)", line):
                out.append(self._weak(ctx, path, i, m.group(1), "hardcoded password comparison"))
            if not path.endswith(".py"):
                for m in re.finditer(r"(?i)\b(password|passwd|pwd)\w*['\"]?\s*:\s*['\"]([^'\"]{1,40})['\"]", line):
                    if m.group(2).lower() in WEAK_PASSWORDS:
                        out.append(self._weak(ctx, path, i, m.group(2), "default password in object literal"))
            for m in re.finditer(r"(?i)INSERT\s+INTO\s+\w*user\w*[^;]*VALUES[^;]*'([^']{1,40})'", line):
                vals = re.findall(r"'([^']{1,40})'", line[m.start():])
                weak = [v for v in vals if v.lower() in WEAK_PASSWORDS]
                if weak:
                    out.append(self._weak(ctx, path, i, weak[0], "default account seeded with a weak password"))
        return [f for f in out if f is not None]

    # ---- python AST: credential assignments / comparisons / kwargs ------------------
    def _python_credentials(self, ctx: ScanContext, path: str) -> list[RawFinding]:
        tree = ctx.tree(path)
        if tree is None:
            return []
        out = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                for t in node.targets:
                    name = t.id if isinstance(t, ast.Name) else (t.attr if isinstance(t, ast.Attribute) else "")
                    if name and PASSWORD_NAME.search(name) and not SECRET_NAME.search(name) \
                            and not DESCRIPTOR_NAME.search(name):
                        val = node.value.value
                        if not val or PLACEHOLDER.search(val) and val.lower() not in WEAK_PASSWORDS:
                            continue
                        if val.lower() in WEAK_PASSWORDS or len(val) < 8:
                            out.append(self._weak(ctx, path, node.lineno, val, f"weak default password in `{name}`"))
                        else:
                            out.append(self._f(ctx, path, node.lineno, "secrets", f"Hardcoded password: {name}",
                                               "low" if ctx.is_test(path) else "high", "medium",
                                               "hardcoded-password",
                                               f"`{name}` holds a literal password ({mask_secret(val)}).",
                                               {"masked": mask_secret(val), "name": name}))
            elif isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg and PASSWORD_NAME.search(kw.arg) and isinstance(kw.value, ast.Constant) \
                            and isinstance(kw.value.value, str) and kw.value.value.lower() in WEAK_PASSWORDS:
                        out.append(self._weak(ctx, path, node.lineno, kw.value.value,
                                              f"weak password passed as `{kw.arg}=`"))
            elif isinstance(node, ast.Dict):
                for k, v in zip(node.keys, node.values):
                    if isinstance(k, ast.Constant) and isinstance(k.value, str) and PASSWORD_NAME.search(k.value) \
                            and isinstance(v, ast.Constant) and isinstance(v.value, str) \
                            and v.value.lower() in WEAK_PASSWORDS:
                        out.append(self._weak(ctx, path, v.lineno, v.value, "weak password in a dictionary"))
        return [f for f in out if f is not None]

    # ---- committed .env files ---------------------------------------------------
    def _env_file(self, ctx: ScanContext, path: str) -> list[RawFinding]:
        out = []
        secrets_found = []
        for i, line in enumerate(ctx.lines(path), 1):
            m = re.match(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*['\"]?([^'\"#\n]*)", line)
            if not m or not m.group(2).strip():
                continue
            key, val = m.group(1), m.group(2).strip()
            if PASSWORD_NAME.search(key) and val.lower() in WEAK_PASSWORDS:
                out.append(self._weak(ctx, path, i, val, f"weak password in committed env file ({key})"))
            elif (SECRET_NAME.search(key) or PASSWORD_NAME.search(key)) and not PLACEHOLDER.search(val) \
                    and not ENV_NAME.match(val):
                secrets_found.append((i, key, val))
        if secrets_found:
            first = secrets_found[0][0]
            keys = ", ".join(k for _, k, _ in secrets_found)
            out.append(self._f(ctx, path, first, "secrets", f"Secrets committed in {PurePosixPath(path).name}",
                               "high", "high", "committed-env-file",
                               f"The environment file contains real-looking values for: {keys}. Environment "
                               f"files should be git-ignored; commit a `.env.example` with placeholders instead.",
                               {"keys": [k for _, k, _ in secrets_found],
                                "masked": {k: mask_secret(v) for _, k, v in secrets_found}},
                               line_end=secrets_found[-1][0]))
        return [f for f in out if f is not None]

    # ---- helpers ------------------------------------------------------------------
    def _weak(self, ctx, path, line, value, how) -> RawFinding | None:
        if value.lower() not in WEAK_PASSWORDS and len(value) >= 8:
            return None
        test = ctx.is_test(path)
        return self._f(ctx, path, line, "weak_credentials", f"Default / weak credential: {how}",
                       "low" if test else "high", "high" if value.lower() in WEAK_PASSWORDS else "medium",
                       "weak-default-credential",
                       f"A weak or default password ({mask_secret(value)}) is part of the code ({how}). Anyone who "
                       f"reads the code — or guesses common passwords — can sign in with it.",
                       {"masked": mask_secret(value), "common_password": value.lower() in WEAK_PASSWORDS})

    def _f(self, ctx, path, line, category, title, sev, conf, rule, msg, data, line_end=None) -> RawFinding:
        snippet_lines = [redact_line(l) for l in ctx.snippet(path, line, line_end).splitlines()]
        return RawFinding(category=category, title=title, severity=sev, confidence=conf, file=path,
                          line_start=line, line_end=line_end, message=msg, tool="sherlock", rule_id=rule,
                          snippet="\n".join(snippet_lines), data=data, redact=True)
