"""Workspace creation and the one-time file walk.

Layout: workspace/projects/<id>/src         the project copy (analysed, never executed)
        workspace/projects/<id>/patches/<n> disposable copies for fix validation
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from app import config
from app.ingest.filters import language_for, skip_dir, skip_reason
from app.ingest.github import IngestError, _rmtree, fetch_github
from app.ingest.zipsafe import UnsafeArchive, extract_zip


@dataclass
class FileRecord:
    path: str                 # posix, relative to src
    size: int
    language: str | None
    sha256: str | None = None
    skipped_reason: str | None = None
    loc: int = 0

    @property
    def analyzed(self) -> bool:
        return self.skipped_reason is None


@dataclass
class WalkResult:
    files: list[FileRecord] = field(default_factory=list)
    discovered: int = 0
    skipped_dirs: dict[str, int] = field(default_factory=dict)

    def coverage(self) -> dict:
        reasons: dict[str, int] = {}
        for f in self.files:
            if f.skipped_reason:
                reasons[f.skipped_reason] = reasons.get(f.skipped_reason, 0) + 1
        for d, n in self.skipped_dirs.items():
            reasons[f"ignored folder ({d})"] = reasons.get(f"ignored folder ({d})", 0) + n
        analyzed = sum(1 for f in self.files if f.analyzed)
        return {
            "discovered": self.discovered,
            "analyzed": analyzed,
            "skipped": self.discovered - analyzed,
            "reasons": dict(sorted(reasons.items(), key=lambda kv: -kv[1])),
        }


def project_dir(project_id: int) -> Path:
    return config.settings.projects_dir / str(project_id)


def src_dir(project_id: int) -> Path:
    """Where the project's analysed copy lives. Normally workspace/projects/<id>/src;
    validation shadows and evaluation cases record their own location."""
    from app import db
    try:
        row = db.one("SELECT workspace_path FROM projects WHERE id=?", (project_id,))
    except Exception:
        row = None
    if row and row["workspace_path"]:
        return Path(row["workspace_path"])
    return project_dir(project_id) / "src"


_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def safe_filename(name: str) -> str:
    name = (name or "").replace("\\", "/").split("/")[-1]
    name = _SAFE_NAME.sub("_", name).strip("._") or "file"
    return name[:120]


def prepare(project_id: int, source_type: str, *, url: str | None = None,
            upload_path: Path | None = None, filename: str | None = None) -> dict:
    """Materialise the project source in its workspace. Returns metadata."""
    s = config.settings
    dest = project_dir(project_id) / "src"
    if dest.exists():
        _rmtree(dest)
    dest.mkdir(parents=True)
    meta: dict = {"source_type": source_type}

    if source_type == "github":
        meta.update(fetch_github(url or "", dest))
    elif source_type == "zip":
        if not upload_path or not upload_path.is_file():
            raise IngestError("No ZIP file was received.")
        try:
            stats = extract_zip(upload_path, dest, max_files=s.max_files,
                                max_total_bytes=s.max_total_mb * 1024 * 1024,
                                max_file_bytes=s.max_file_kb * 1024, max_ratio=s.max_zip_ratio)
        except UnsafeArchive as exc:
            raise IngestError(f"ZIP rejected: {exc}")
        if stats["extracted"] == 0:
            raise IngestError("The ZIP did not contain any files that could be analysed.")
        meta["zip_skipped"] = stats["skipped"][:200]
    elif source_type == "demo":
        if not s.demo_repo_dir.is_dir():
            raise IngestError("Demo repository is missing from this installation.")
        shutil.copytree(s.demo_repo_dir, dest, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.db"))
    elif source_type == "file":
        if not upload_path or not upload_path.is_file():
            raise IngestError("No file was received.")
        name = safe_filename(filename or upload_path.name)
        if language_for(name) is None:
            raise IngestError(f"'{name}' is not a supported source file type.")
        if upload_path.stat().st_size > s.max_file_kb * 1024:
            raise IngestError(f"The file is larger than the {s.max_file_kb} KB limit.")
        shutil.copyfile(upload_path, dest / name)
    else:
        raise IngestError(f"Unknown source type: {source_type}")
    return meta


def walk(root: Path) -> WalkResult:
    """Inventory every file once. Never follows symlinks."""
    s = config.settings
    max_bytes = s.max_file_kb * 1024
    result = WalkResult()
    root = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        kept = []
        for d in dirnames:
            full = Path(dirpath) / d
            if full.is_symlink():
                continue
            if skip_dir(d):
                result.skipped_dirs[d] = result.skipped_dirs.get(d, 0) + _count_files(full)
                continue
            kept.append(d)
        dirnames[:] = sorted(kept)
        for name in sorted(filenames):
            full = Path(dirpath) / name
            rel = full.relative_to(root).as_posix()
            result.discovered += 1
            if full.is_symlink():
                result.files.append(FileRecord(rel, 0, None, skipped_reason="symlink (not followed)"))
                continue
            if len(result.files) >= s.max_files:
                result.files.append(FileRecord(rel, 0, None, skipped_reason="file limit reached"))
                continue
            try:
                size = full.stat().st_size
                with open(full, "rb") as fh:
                    head = fh.read(8192)
            except OSError:
                result.files.append(FileRecord(rel, 0, None, skipped_reason="unreadable"))
                continue
            reason = skip_reason(rel, size, max_bytes, head)
            rec = FileRecord(rel, size, language_for(rel), skipped_reason=reason)
            if reason is None:
                data = full.read_bytes()
                rec.sha256 = hashlib.sha256(data).hexdigest()
                rec.loc = data.count(b"\n") + (1 if data and not data.endswith(b"\n") else 0)
            result.files.append(rec)
    result.discovered += sum(result.skipped_dirs.values())
    return result


def _count_files(path: Path) -> int:
    n = 0
    for _r, _d, files in os.walk(path, followlinks=False):
        n += len(files)
        if n > 100000:
            break
    return n


def read_text(root: Path, rel: str, max_bytes: int | None = None) -> str:
    """Read a workspace file as text, refusing anything outside `root`."""
    root = root.resolve()
    target = (root / rel).resolve()
    if root not in target.parents:
        raise ValueError("path escapes workspace")
    if target.is_symlink():
        raise ValueError("symlink")
    limit = max_bytes or config.settings.max_file_kb * 1024
    with open(target, "rb") as fh:
        data = fh.read(limit)
    return data.decode("utf-8", errors="replace")


__all__ = ["IngestError", "UnsafeArchive", "prepare", "walk", "read_text", "src_dir",
           "project_dir", "FileRecord", "WalkResult", "safe_filename"]
