"""Which files are analysed, and why others are skipped (coverage reasons)."""
from __future__ import annotations

from pathlib import PurePosixPath

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor",
    "venv", ".venv", "env", ".env.d", "virtualenv", "__pycache__", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", ".tox", ".nox", "dist", "build", ".next",
    ".nuxt", ".svelte-kit", "out", "coverage", ".cache", ".parcel-cache",
    "site-packages", ".idea", ".vscode", "target", ".gradle", ".terraform",
    "htmlcov", ".eggs", ".turbo", ".vercel", ".netlify", ".output",
}

LANGUAGE_BY_EXT = {
    ".py": "Python", ".pyw": "Python",
    ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript",
    ".html": "HTML", ".htm": "HTML", ".jinja": "HTML", ".jinja2": "HTML", ".j2": "HTML",
    ".css": "CSS", ".scss": "CSS", ".sass": "CSS", ".less": "CSS",
    ".vue": "Vue", ".svelte": "Svelte",
    ".json": "JSON", ".yml": "YAML", ".yaml": "YAML", ".toml": "TOML",
    ".ini": "INI", ".cfg": "INI", ".conf": "Config", ".env": "Env",
    ".md": "Markdown", ".rst": "reStructuredText", ".txt": "Text",
    ".sql": "SQL", ".sh": "Shell", ".bash": "Shell", ".ps1": "PowerShell", ".bat": "Batch",
    ".java": "Java", ".kt": "Kotlin", ".go": "Go", ".rb": "Ruby", ".php": "PHP",
    ".cs": "C#", ".c": "C", ".h": "C", ".cpp": "C++", ".hpp": "C++", ".rs": "Rust",
    ".swift": "Swift", ".dart": "Dart", ".xml": "XML", ".graphql": "GraphQL",
    ".prisma": "Prisma",
}
SPECIAL_NAMES = {
    "dockerfile": "Docker", "procfile": "Config", "makefile": "Make",
    ".env": "Env", ".env.example": "Env", ".env.local": "Env", ".env.production": "Env",
    ".env.development": "Env", ".gitignore": "Config", ".dockerignore": "Config",
    "requirements.txt": "Text", "pipfile": "TOML",
}
# Languages we analyse deeply (indexer + scanners). Others are inventoried.
DEEP_LANGUAGES = {"Python", "JavaScript", "TypeScript"}
TEXT_LANGUAGES = set(LANGUAGE_BY_EXT.values()) | set(SPECIAL_NAMES.values())

BINARY_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff", ".psd",
    ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".tar", ".jar",
    ".war", ".exe", ".dll", ".so", ".dylib", ".bin", ".o", ".a", ".class", ".pyc",
    ".pyo", ".whl", ".egg", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3",
    ".mp4", ".mov", ".avi", ".webm", ".wav", ".ogg", ".flac", ".sqlite", ".sqlite3",
    ".db", ".pkl", ".npy", ".npz", ".h5", ".onnx", ".pt", ".ckpt", ".svgz", ".dmg",
    ".iso", ".apk", ".ipa", ".docx", ".xlsx", ".pptx", ".doc", ".xls", ".ppt",
}
GENERATED_SUFFIXES = (".min.js", ".min.css", ".bundle.js", ".map", ".lock.json")
LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
             "pipfile.lock", "composer.lock", "gemfile.lock", "cargo.lock"}


def language_for(path: str) -> str | None:
    p = PurePosixPath(path)
    name = p.name.lower()
    if name in SPECIAL_NAMES:
        return SPECIAL_NAMES[name]
    if name.startswith(".env"):
        return "Env"
    if name.startswith("dockerfile"):
        return "Docker"
    return LANGUAGE_BY_EXT.get(p.suffix.lower())


def skip_dir(name: str) -> bool:
    return name in SKIP_DIRS or name.endswith(".egg-info")


def skip_reason(path: str, size: int, max_file_bytes: int, head: bytes | None = None) -> str | None:
    """Return why a file is not analysed, or None if it will be analysed."""
    p = PurePosixPath(path)
    name = p.name.lower()
    if p.suffix.lower() in BINARY_EXT:
        return "binary"
    if name in LOCKFILES:
        return "lockfile (dependency data only)"
    if name.endswith(GENERATED_SUFFIXES):
        return "generated/minified"
    if size > max_file_bytes:
        return "oversized"
    if head is not None and b"\x00" in head[:4096]:
        return "binary"
    if language_for(path) is None:
        return "unsupported file type"
    if head is not None and _looks_minified(head):
        return "generated/minified"
    return None


def _looks_minified(head: bytes) -> bool:
    sample = head[:8192]
    lines = sample.split(b"\n")
    return len(sample) > 4000 and len(lines) <= 3
