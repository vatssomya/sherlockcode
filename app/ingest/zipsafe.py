"""Defensive ZIP extraction for untrusted archives.

Defends against: path traversal ("zip slip"), absolute paths and drive
letters, symlinks, zip bombs (total size, per-file size, compression ratio,
entry count) and archives that lie about their sizes (we count bytes while
streaming and abort when a limit is crossed).
"""
from __future__ import annotations

import stat
import zipfile
from pathlib import Path, PurePosixPath

from app.ingest.filters import skip_dir


class UnsafeArchive(Exception):
    """Raised with a user-facing explanation."""


CHUNK = 64 * 1024


def _safe_member_path(name: str) -> PurePosixPath | None:
    """Normalise a member name; None for entries we silently drop (dirs)."""
    name = name.replace("\\", "/")
    if name.endswith("/"):
        return None
    if name.startswith("/") or (len(name) > 1 and name[1] == ":"):
        raise UnsafeArchive(f"Archive entry uses an absolute path: {name!r}")
    parts = [p for p in PurePosixPath(name).parts if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise UnsafeArchive(f"Archive entry tries to escape the folder: {name!r}")
    if not parts:
        return None
    return PurePosixPath(*parts)


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0xFFFF
    return stat.S_ISLNK(mode)


def extract_zip(zip_path: Path, dest: Path, *, max_files: int, max_total_bytes: int,
                max_file_bytes: int, max_ratio: int) -> dict:
    """Extract safely into `dest`. Returns stats including skipped entries."""
    dest = dest.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    stats = {"extracted": 0, "skipped": [], "bytes": 0}
    try:
        zf = zipfile.ZipFile(zip_path)
    except zipfile.BadZipFile as exc:
        raise UnsafeArchive("This file is not a valid ZIP archive.") from exc
    with zf:
        infos = zf.infolist()
        if len(infos) > max_files * 2:
            raise UnsafeArchive(f"Archive has {len(infos)} entries (limit {max_files * 2}).")
        declared = sum(i.file_size for i in infos)
        if declared > max_total_bytes:
            raise UnsafeArchive(
                f"Archive expands to {declared / 1e6:.1f} MB (limit {max_total_bytes / 1e6:.0f} MB).")
        # strip a single common top folder (GitHub-style zips)
        names = [_safe_member_path(i.filename) for i in infos]
        tops = {n.parts[0] for n in names if n is not None and len(n.parts) > 1}
        files_at_root = any(n is not None and len(n.parts) == 1 for n in names)
        strip = tops.pop() if len(tops) == 1 and not files_at_root else None

        total = 0
        for info, rel in zip(infos, names):
            if rel is None:
                continue
            if _is_symlink(info):
                stats["skipped"].append((str(rel), "symlink (rejected)"))
                continue
            if info.flag_bits & 0x1:
                raise UnsafeArchive("Encrypted archives are not supported.")
            if strip and rel.parts[0] == strip:
                rel = PurePosixPath(*rel.parts[1:])
                if not rel.parts:
                    continue
            if any(skip_dir(p) for p in rel.parts[:-1]):
                stats["skipped"].append((str(rel), "ignored folder"))
                continue
            if info.file_size > max_file_bytes:
                stats["skipped"].append((str(rel), "oversized"))
                continue
            if info.compress_size and info.file_size / max(info.compress_size, 1) > max_ratio:
                raise UnsafeArchive(
                    f"Suspicious compression ratio for {rel} — possible zip bomb.")
            if stats["extracted"] >= max_files:
                stats["skipped"].append((str(rel), "file limit reached"))
                continue
            target = (dest / Path(*rel.parts)).resolve()
            if dest != target and dest not in target.parents:
                raise UnsafeArchive(f"Archive entry resolves outside the workspace: {rel}")
            target.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            with zf.open(info) as src, open(target, "wb") as out:
                while True:
                    chunk = src.read(CHUNK)
                    if not chunk:
                        break
                    written += len(chunk)
                    total += len(chunk)
                    if written > max_file_bytes:
                        out.close()
                        target.unlink(missing_ok=True)
                        stats["skipped"].append((str(rel), "oversized (actual size)"))
                        break
                    if total > max_total_bytes:
                        raise UnsafeArchive("Archive expands beyond the size limit — aborted.")
                    out.write(chunk)
            if target.exists():
                stats["extracted"] += 1
        stats["bytes"] = total
    return stats
