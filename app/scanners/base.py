"""Scanner adapter framework.

Every scanner (built-in or external) returns `RawFinding`s — downstream code
never sees raw Semgrep/Bandit JSON. `ScanContext` gives scanners read-only,
cached access to the indexed project.
"""
from __future__ import annotations

import ast
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from app import config, db
from app.ingest.workspace import read_text

SECRET_MASK_RE = re.compile(r"(['\"])([^'\"\n]{4})([^'\"\n]{2,})\1")


@dataclass
class TrailStep:
    kind: str           # source | propagation | call | sink | note
    file: str
    line: int
    label: str
    code: str = ""

    def as_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass
class RawFinding:
    category: str
    title: str
    severity: str
    confidence: str
    file: str | None
    line_start: int | None
    message: str
    tool: str
    rule_id: str
    line_end: int | None = None
    cwe: str | None = None
    snippet: str | None = None
    trail: list[TrailStep] = field(default_factory=list)
    is_candidate: bool = False
    related: dict = field(default_factory=dict)
    data: dict = field(default_factory=dict)
    redact: bool = False   # snippet contains a secret value → mask it


class ScanContext:
    def __init__(self, project_id: int, root: Path):
        self.project_id = project_id
        self.root = root
        self.files = [dict(r) for r in db.query(
            "SELECT path, language, role FROM files WHERE project_id=? AND analyzed=1 ORDER BY path", (project_id,))]
        self.routes = [db.row_dict(r, ["params_json"]) for r in db.query(
            "SELECT * FROM routes WHERE project_id=?", (project_id,))]
        self.dependencies = [dict(r) for r in db.query(
            "SELECT * FROM dependencies WHERE project_id=?", (project_id,))]
        self._roles = {f["path"]: f["role"] for f in self.files}
        self._text: dict[str, str] = {}
        self._ast: dict[str, ast.AST | None] = {}
        self._symbols: dict[str, list[dict]] | None = None

    # ---- file access ---------------------------------------------------------
    def files_by_lang(self, *langs: str) -> list[dict]:
        return [f for f in self.files if f["language"] in langs]

    def text(self, path: str) -> str:
        if path not in self._text:
            try:
                self._text[path] = read_text(self.root, path)
            except (OSError, ValueError):
                self._text[path] = ""
        return self._text[path]

    def lines(self, path: str) -> list[str]:
        return self.text(path).splitlines()

    def line(self, path: str, n: int) -> str:
        ls = self.lines(path)
        return ls[n - 1] if 0 < n <= len(ls) else ""

    def snippet(self, path: str, start: int, end: int | None = None, pad: int = 2) -> str:
        ls = self.lines(path)
        end = end or start
        a, b = max(1, start - pad), min(len(ls), end + pad)
        return "\n".join(ls[a - 1:b])

    def tree(self, path: str) -> ast.AST | None:
        if path not in self._ast:
            try:
                self._ast[path] = ast.parse(self.text(path))
            except (SyntaxError, ValueError):
                self._ast[path] = None
        return self._ast[path]

    def role(self, path: str) -> str | None:
        return self._roles.get(path)

    def is_test(self, path: str) -> bool:
        return self.role(path) == "test"

    def is_client_side(self, path: str) -> bool:
        p = PurePosixPath(path.lower())
        if self.role(path) in ("frontend", "template"):
            return True
        return any(x in ("static", "public", "frontend", "client", "www", "assets") for x in p.parts[:-1])

    # ---- symbols / routes ------------------------------------------------------
    def symbols(self, path: str) -> list[dict]:
        if self._symbols is None:
            self._symbols = {}
            for r in db.query("SELECT f.path, s.* FROM symbols s JOIN files f ON f.id=s.file_id "
                              "WHERE s.project_id=?", (self.project_id,)):
                self._symbols.setdefault(r["path"], []).append(dict(r))
        return self._symbols.get(path, [])

    def enclosing_symbol(self, path: str, line: int) -> dict | None:
        best = None
        for s in self.symbols(path):
            if s["kind"] != "class" and s["line_start"] <= line <= (s["line_end"] or s["line_start"]):
                if best is None or s["line_start"] >= best["line_start"]:
                    best = s
        return best

    def route_for(self, path: str, line: int) -> dict | None:
        """The route whose handler contains `line` (None if not in a handler)."""
        sym = self.enclosing_symbol(path, line)
        for r in self.routes:
            if r["file"] != path:
                continue
            if sym and r["handler"] == sym["qualname"]:
                return r
            if "inline handler" in (r["handler"] or "") and r["line"] <= line <= r["line"] + 60:
                return r
        return None


def mask_secret(value: str) -> str:
    value = value or ""
    if len(value) <= 4:
        return "****"
    return f"{value[:4]}…({len(value)} chars)"


_PROVIDER_RE = re.compile(
    r"(AKIA|ASIA)[0-9A-Z]{16}|sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|"
    r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,}|"
    r"AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
_ENV_ASSIGN_RE = re.compile(r"^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*)([^'\"\s#][^#\n]*)$")
_SECRETISH = re.compile(r"(secret|key|token|pass|pwd|credential|auth|jwt|private)", re.I)
_URL_PW_RE = re.compile(r"(://[^:\s'\"/@]+:)([^@\s'\"]+)(@)")


def redact_line(line: str) -> str:
    """Mask secret-looking values in one line of code/config."""
    line = _PROVIDER_RE.sub(lambda m: m.group(0)[:4] + "…", line)
    line = _URL_PW_RE.sub(lambda m: m.group(1) + "****" + m.group(3), line)
    m = _ENV_ASSIGN_RE.match(line)
    if m and _SECRETISH.search(m.group(1)):
        v = m.group(2).strip()
        return m.group(1) + (v[:4] + "…" if len(v) > 4 else "****")
    if _SECRETISH.search(line):
        line = SECRET_MASK_RE.sub(lambda mm: f"{mm.group(1)}{mm.group(2)}…{mm.group(1)}", line)
    return line


def redact_text(text: str) -> str:
    return "\n".join(redact_line(l) for l in text.splitlines())


class Scanner:
    name = "base"
    label = "Base scanner"
    external = False

    def available(self) -> tuple[bool, str]:
        return True, "built-in"

    def run(self, ctx: ScanContext) -> list[RawFinding]:
        raise NotImplementedError


class ToolError(Exception):
    pass


def run_tool(cmd: list[str], timeout: int | None = None, cwd: Path | None = None) -> tuple[int, str, str]:
    """Run an external analyser safely: argument list (never a shell),
    timeout, and capped output written to a temp file first."""
    s = config.settings
    timeout = timeout or s.scanner_timeout_s
    limit = s.scanner_max_output_mb * 1024 * 1024
    exe = shutil.which(cmd[0])
    if not exe:
        raise ToolError(f"{cmd[0]} is not installed")
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        env = {**os.environ, "PYTHONIOENCODING": "utf-8", "SEMGREP_SEND_METRICS": "off",
               "SEMGREP_ENABLE_VERSION_CHECK": "0"}
        try:
            proc = subprocess.run([exe, *cmd[1:]], stdout=out, stderr=err, timeout=timeout,
                                  cwd=str(cwd) if cwd else None, env=env, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise ToolError(f"{cmd[0]} timed out after {timeout}s")
        size = out.tell()
        if size > limit:
            raise ToolError(f"{cmd[0]} produced {size / 1e6:.0f} MB of output (limit {limit / 1e6:.0f} MB)")
        out.seek(0)
        err.seek(0)
        return (proc.returncode, out.read().decode("utf-8", "replace"),
                err.read(200_000).decode("utf-8", "replace"))
