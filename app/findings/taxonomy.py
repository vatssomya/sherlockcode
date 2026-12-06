"""Sherlock Code security taxonomy: the 9 core categories (+ an informational
prompt-injection category) with CWE mapping, display names and remediation
hints. "Predictable endpoints" is deliberately NOT a category — public
endpoints are investigated through the Attack Surface Map instead."""
from __future__ import annotations

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEVERITY_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium",
                  "low": "Low", "info": "Informational"}
SEVERITY_WEIGHT = {"critical": 10.0, "high": 6.0, "medium": 3.0, "low": 1.0, "info": 0.2}
CONFIDENCES = ["high", "medium", "low"]
CONFIDENCE_WEIGHT = {"high": 1.0, "medium": 0.7, "low": 0.45}

CATEGORIES: dict[str, dict] = {
    "secrets": {
        "name": "Hardcoded Secret / Exposed API Key", "short": "Secrets",
        "cwe": "CWE-798", "order": 1,
        "hint": "Load secrets from environment variables or a secret manager, "
                "remove them from the code, and rotate any value that was committed.",
    },
    "weak_credentials": {
        "name": "Default / Weak Credentials", "short": "Weak Credentials",
        "cwe": "CWE-1392", "order": 2,
        "hint": "Remove default accounts and passwords; require strong passwords "
                "supplied at deployment time.",
    },
    "sqli": {
        "name": "SQL Injection", "short": "SQL Injection", "cwe": "CWE-89", "order": 3,
        "hint": "Use parameterised queries / bound parameters; never build SQL by "
                "string concatenation, f-strings or format().",
    },
    "access_control": {
        "name": "Broken Access Control / IDOR", "short": "Access Control",
        "cwe": "CWE-639", "order": 4,
        "hint": "Require authentication on sensitive routes and check that the "
                "requested object belongs to the current user before returning it.",
    },
    "rate_limiting": {
        "name": "Missing Rate Limiting", "short": "Rate Limiting", "cwe": "CWE-307", "order": 5,
        "hint": "Add rate limiting (e.g. Flask-Limiter, express-rate-limit) to "
                "authentication and other abuse-prone endpoints.",
    },
    "info_exposure": {
        "name": "Information Exposure", "short": "Info Exposure", "cwe": "CWE-209", "order": 6,
        "hint": "Return generic error messages to clients; log details server-side.",
    },
    "weak_crypto": {
        "name": "Weak Cryptography", "short": "Weak Crypto", "cwe": "CWE-327", "order": 7,
        "hint": "Use bcrypt/argon2/scrypt for passwords, SHA-256+ for integrity, "
                "and the `secrets` module (or crypto.randomBytes) for tokens.",
    },
    "insecure_config": {
        "name": "Debug / Insecure Configuration", "short": "Insecure Config",
        "cwe": "CWE-489", "order": 8,
        "hint": "Drive debug and security settings from environment variables, "
                "defaulting to the safe production value.",
    },
    "vulnerable_dependency": {
        "name": "Vulnerable Dependency", "short": "Dependencies", "cwe": "CWE-1395", "order": 9,
        "hint": "Upgrade to a patched version and pin versions with a lockfile.",
    },
    "prompt_injection": {
        "name": "Possible Prompt-Injection Text", "short": "AI Manipulation",
        "cwe": "CWE-1427", "order": 10,
        "hint": "Text in the repository addresses AI reviewers. It was treated as "
                "data; review why it is there.",
    },
    "other": {
        "name": "Other Security Finding", "short": "Other", "cwe": "", "order": 11,
        "hint": "Reported by an external analyser outside Sherlock's nine core categories.",
    },
}

CORE_CATEGORIES = [k for k in CATEGORIES if k not in ("prompt_injection", "other")]


def category_name(key: str) -> str:
    return CATEGORIES.get(key, {}).get("name", key)


def cwe_for(key: str) -> str:
    return CATEGORIES.get(key, {}).get("cwe", "")


def clamp_severity(base: str, proposed: str | None) -> str:
    """AI may move severity at most one level from the deterministic base."""
    if proposed not in SEVERITIES:
        return base
    bi, pi = SEVERITIES.index(base), SEVERITIES.index(proposed)
    if abs(pi - bi) <= 1:
        return proposed
    return SEVERITIES[bi + (1 if pi > bi else -1)]


def worst(severities) -> str | None:
    present = [s for s in severities if s in SEVERITIES]
    return min(present, key=SEVERITIES.index) if present else None
