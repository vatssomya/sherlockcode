"""Controlled patch application.

Patches are lists of search/replace blocks (more reliable than unified
diffs for small local models). A block applies only if its `find` text
occurs EXACTLY ONCE in an existing, analysed file inside the project copy.
Patches are applied to a disposable copy — never to the project source —
and a unified diff is produced for review and download.
"""
from __future__ import annotations

import difflib
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from app import db
from app.ingest.workspace import project_dir, src_dir

LINE_PREFIX = re.compile(r"^\s{0,6}\d{1,6}\| ?", re.M)


class PatchError(Exception):
    pass


@dataclass
class ApplyResult:
    ok: bool
    workdir: Path | None = None
    changed: list[str] = field(default_factory=list)
    diff: str = ""
    error: str | None = None


def _safe_rel(rel: str) -> str:
    rel = (rel or "").replace("\\", "/").strip()
    while rel.startswith("./"):
        rel = rel[2:]
    p = PurePosixPath(rel)
    if p.is_absolute() or ".." in p.parts or not p.parts:
        raise PatchError(f"Refusing to patch path outside the project: {rel!r}")
    return p.as_posix()


def _normalise_block(find: str) -> list[str]:
    """Candidate spellings of `find`: as given, without copied line-number
    prefixes ('  12| '), and with trailing whitespace trimmed."""
    cands = [find]
    stripped = LINE_PREFIX.sub("", find)
    if stripped != find:
        cands.append(stripped)
    cands += [c.rstrip("\n") for c in list(cands) if c.endswith("\n")]
    return list(dict.fromkeys(cands))


def disposable_copy(project_id: int, label: str) -> Path:
    base = project_dir(project_id) / "patches" / label
    if base.exists():
        shutil.rmtree(base, ignore_errors=True)
    shutil.copytree(src_dir(project_id), base / "src", symlinks=True)
    return base / "src"


def apply_blocks(project_id: int, blocks: list[dict], label: str) -> ApplyResult:
    allowed = {r["path"] for r in db.query("SELECT path FROM files WHERE project_id=? AND analyzed=1", (project_id,))}
    work = disposable_copy(project_id, label)
    originals: dict[str, str] = {}
    current: dict[str, str] = {}
    try:
        for i, b in enumerate(blocks, 1):
            rel = _safe_rel(b["file"])
            if rel not in allowed:
                # tolerate the model giving just a file name when it is unique
                matches = [p for p in allowed if p.endswith("/" + rel) or p == rel]
                if len(matches) != 1:
                    raise PatchError(f"Block {i}: '{rel}' is not an analysed file of this project.")
                rel = matches[0]
            target = (work / rel).resolve()
            if work.resolve() not in target.parents or target.is_symlink() or not target.is_file():
                raise PatchError(f"Block {i}: refusing to write {rel}.")
            if rel not in current:
                raw = target.read_bytes().decode("utf-8", errors="strict")
                originals[rel] = raw
                current[rel] = raw
            text = current[rel]
            crlf = "\r\n" in text
            norm = text.replace("\r\n", "\n")
            applied = False
            for cand in _normalise_block(b["find"].replace("\r\n", "\n")):
                if not cand.strip():
                    continue
                n = norm.count(cand)
                if n == 1:
                    repl = b["replace"].replace("\r\n", "\n")
                    if cand is not b["find"] and LINE_PREFIX.search(b["replace"] or ""):
                        repl = LINE_PREFIX.sub("", repl)
                    norm = norm.replace(cand, repl, 1)
                    applied = True
                    break
                if n > 1:
                    raise PatchError(f"Block {i}: the text to replace occurs {n} times in {rel}; it must be unique.")
            if not applied:
                raise PatchError(f"Block {i}: the text to replace was not found in {rel} (it must match the "
                                 f"current code exactly).")
            current[rel] = norm.replace("\n", "\r\n") if crlf else norm
        for rel, text in current.items():
            (work / rel).write_bytes(text.encode("utf-8"))
    except UnicodeDecodeError:
        return ApplyResult(False, work, error="Target file is not valid UTF-8 text.")
    except PatchError as exc:
        return ApplyResult(False, work, error=str(exc))
    diff = []
    for rel in sorted(current):
        diff += difflib.unified_diff(originals[rel].splitlines(keepends=True), current[rel].splitlines(keepends=True),
                                     fromfile=f"a/{rel}", tofile=f"b/{rel}")
    diff_text = "".join(d if d.endswith("\n") else d + "\n" for d in diff)
    return ApplyResult(True, work, sorted(current), diff_text)
