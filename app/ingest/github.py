"""Public GitHub repository retrieval.

Only `https://github.com/<owner>/<repo>` URLs are accepted — any other host,
scheme, credentials or port is rejected, which rules out SSRF through the
repository URL. The clone is shallow, hook-free, submodule-free and has LFS
smudging and symlinks disabled; if git is unavailable we fall back to
GitHub's ZIP download, extracted with the same safety checks as uploads.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from app import config
from app.ingest.zipsafe import UnsafeArchive, extract_zip

_URL_RE = re.compile(
    r"^https://github\.com/(?P<owner>[A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/"
    r"(?P<repo>[A-Za-z0-9._-]{1,100}?)(?:\.git)?/?$"
)


class IngestError(Exception):
    """User-facing ingestion error."""


@dataclass
class RepoRef:
    owner: str
    repo: str

    @property
    def url(self) -> str:
        return f"https://github.com/{self.owner}/{self.repo}"

    @property
    def clone_url(self) -> str:
        return f"{self.url}.git"


def parse_github_url(url: str) -> RepoRef:
    url = (url or "").strip()
    if not url:
        raise IngestError("Please paste a GitHub repository URL.")
    if len(url) > 300:
        raise IngestError("That URL is too long to be a GitHub repository URL.")
    # Accept the common /tree/<branch> form by trimming it (branch is ignored:
    # we analyse the default branch).
    url = re.sub(r"/(tree|blob)/[^?#]*$", "", url)
    url = url.split("#")[0].split("?")[0]
    m = _URL_RE.match(url)
    if not m:
        raise IngestError(
            "Only public repository URLs of the form https://github.com/<owner>/<repo> are accepted.")
    repo = m.group("repo")
    if repo in {".", ".."}:
        raise IngestError("Invalid repository name.")
    return RepoRef(m.group("owner"), repo)


def _api_metadata(ref: RepoRef) -> dict:
    """Best-effort metadata (size, license, default branch). Never fatal."""
    req = urllib.request.Request(
        f"https://api.github.com/repos/{ref.owner}/{ref.repo}",
        headers={"Accept": "application/vnd.github+json", "User-Agent": "sherlock-code"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read(2_000_000))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise IngestError("Repository not found, or it is private. Only public repositories are supported.")
        return {}
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return {}
    return {
        "size_kb": data.get("size"),
        "license": (data.get("license") or {}).get("spdx_id"),
        "default_branch": data.get("default_branch"),
        "private": data.get("private"),
        "description": data.get("description"),
    }


def _rmtree(path: Path) -> None:
    def _onerror(func, p, _exc):
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except OSError:
            pass
    shutil.rmtree(path, onerror=_onerror)


def _dir_size(path: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            try:
                total += (Path(root) / f).lstat().st_size
            except OSError:
                pass
    return total


def fetch_github(url: str, dest: Path) -> dict:
    """Retrieve the repository into `dest`. Returns metadata."""
    s = config.settings
    ref = parse_github_url(url)
    meta = _api_metadata(ref)
    if meta.get("private"):
        raise IngestError("This repository is private. Only public repositories are supported.")
    if meta.get("size_kb") and meta["size_kb"] / 1024 > s.max_repo_mb:
        raise IngestError(
            f"Repository is about {meta['size_kb'] / 1024:.0f} MB, above the {s.max_repo_mb} MB limit.")
    dest.mkdir(parents=True, exist_ok=True)
    meta.update({"owner": ref.owner, "repo": ref.repo, "url": ref.url, "method": None, "commit": None})

    git = shutil.which("git")
    if git:
        try:
            meta["commit"] = _clone(git, ref, dest, s.clone_timeout_s)
            meta["method"] = "git clone --depth 1"
        except IngestError:
            raise
        except Exception as exc:  # fall back to zip download
            meta["clone_error"] = str(exc)[:300]
            _clear_dir(dest)
    if not meta["method"]:
        _download_zip(ref, dest)
        meta["method"] = "codeload zip"

    size = _dir_size(dest)
    if size > s.max_repo_mb * 1024 * 1024:
        _clear_dir(dest)
        raise IngestError(f"Repository content exceeds the {s.max_repo_mb} MB limit.")
    return meta


def _clear_dir(path: Path) -> None:
    if path.exists():
        _rmtree(path)
    path.mkdir(parents=True, exist_ok=True)


def _clone(git: str, ref: RepoRef, dest: Path, timeout: int) -> str | None:
    empty_hooks = Path(tempfile.mkdtemp(prefix="sherlock-hooks-"))
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_ASKPASS": "", "SSH_ASKPASS": ""}
    cmd = [
        git, "-c", f"core.hooksPath={empty_hooks}", "-c", "protocol.file.allow=never",
        "-c", "protocol.ext.allow=never", "-c", "core.symlinks=false",
        "-c", "submodule.recurse=false", "-c", "core.fsmonitor=false",
        "clone", "--depth", "1", "--single-branch", "--no-tags",
        "--no-recurse-submodules", "--", ref.clone_url, str(dest),
    ]
    try:
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise IngestError(f"Cloning took longer than {timeout}s and was stopped. The repository may be too large.")
    finally:
        shutil.rmtree(empty_hooks, ignore_errors=True)
    if proc.returncode != 0:
        err = (proc.stderr or "").strip().splitlines()[-1:] or ["unknown error"]
        if "not found" in err[0].lower() or "authentication" in err[0].lower():
            raise IngestError("Repository not found, or it is private. Only public repositories are supported.")
        raise RuntimeError(f"git clone failed: {err[0][:200]}")
    commit = None
    try:
        rp = subprocess.run([git, "-C", str(dest), "rev-parse", "HEAD"], capture_output=True,
                            text=True, timeout=15, env=env)
        commit = rp.stdout.strip() or None
    except Exception:
        pass
    gitdir = dest / ".git"
    if gitdir.exists():
        _rmtree(gitdir)
    return commit


def _download_zip(ref: RepoRef, dest: Path) -> None:
    s = config.settings
    url = f"https://codeload.github.com/{ref.owner}/{ref.repo}/zip/HEAD"
    limit = s.max_repo_mb * 1024 * 1024
    req = urllib.request.Request(url, headers={"User-Agent": "sherlock-code"})
    tmp = Path(tempfile.mkstemp(prefix="sherlock-gh-", suffix=".zip")[1])
    try:
        try:
            with urllib.request.urlopen(req, timeout=s.clone_timeout_s) as resp, open(tmp, "wb") as out:
                got = 0
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    got += len(chunk)
                    if got > limit:
                        raise IngestError(f"Repository download exceeds the {s.max_repo_mb} MB limit.")
                    out.write(chunk)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise IngestError("Repository not found, or it is private.")
            raise IngestError(f"GitHub download failed (HTTP {exc.code}). Try again or upload a ZIP.")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise IngestError(f"Could not reach GitHub ({exc}). Check your connection or upload a ZIP instead.")
        try:
            extract_zip(tmp, dest, max_files=s.max_files, max_total_bytes=s.max_total_mb * 1024 * 1024,
                        max_file_bytes=s.max_file_kb * 1024, max_ratio=s.max_zip_ratio)
        except UnsafeArchive as exc:
            raise IngestError(f"Downloaded archive rejected: {exc}")
    finally:
        tmp.unlink(missing_ok=True)
