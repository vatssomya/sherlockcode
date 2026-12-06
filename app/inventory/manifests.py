"""Dependency manifest parsing (read as data only — nothing is installed)."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11
    tomllib = None


@dataclass
class Dependency:
    ecosystem: str
    name: str
    version: str | None      # exact version when known
    spec: str                # raw specifier as written
    pinned: bool
    manifest: str
    dev: bool = False


_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*([<>=!~^]=?[^;#\s]*(?:\s*,\s*[<>=!~]=?[^;#\s,]*)*)?")


def _norm_py(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_requirements(text: str, manifest: str) -> list[Dependency]:
    deps = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http:", "https:", ".", "/")):
            continue
        m = _REQ_LINE.match(line)
        if not m:
            continue
        name, spec = m.group(1), (m.group(3) or "").replace(" ", "")
        exact = None
        mm = re.fullmatch(r"===?([A-Za-z0-9.+!-]+)", spec)
        if mm:
            exact = mm.group(1)
        deps.append(Dependency("PyPI", _norm_py(name), exact, spec, exact is not None, manifest))
    return deps


def _py_spec_dep(item: str, manifest: str, dev: bool = False) -> Dependency | None:
    m = _REQ_LINE.match(item)
    if not m:
        return None
    spec = (m.group(3) or "").replace(" ", "")
    mm = re.fullmatch(r"===?([A-Za-z0-9.+!-]+)", spec)
    exact = mm.group(1) if mm else None
    return Dependency("PyPI", _norm_py(m.group(1)), exact, spec, exact is not None, manifest, dev)


def parse_pyproject(text: str, manifest: str) -> list[Dependency]:
    if tomllib is None:
        return []
    try:
        data = tomllib.loads(text)
    except Exception:
        return []
    deps: list[Dependency] = []
    for item in data.get("project", {}).get("dependencies", []) or []:
        d = _py_spec_dep(str(item), manifest)
        if d:
            deps.append(d)
    poetry = data.get("tool", {}).get("poetry", {})
    for section, dev in (("dependencies", False), ("dev-dependencies", True)):
        for name, spec in (poetry.get(section) or {}).items():
            if name.lower() == "python":
                continue
            spec_s = spec if isinstance(spec, str) else str((spec or {}).get("version", ""))
            exact = spec_s if re.fullmatch(r"\d[\w.+-]*", spec_s or "") else None
            deps.append(Dependency("PyPI", _norm_py(name), exact, spec_s, exact is not None, manifest, dev))
    return deps


def parse_pipfile(text: str, manifest: str) -> list[Dependency]:
    if tomllib is None:
        return []
    try:
        data = tomllib.loads(text)
    except Exception:
        return []
    deps = []
    for section, dev in (("packages", False), ("dev-packages", True)):
        for name, spec in (data.get(section) or {}).items():
            spec_s = spec if isinstance(spec, str) else str((spec or {}).get("version", "*"))
            mm = re.fullmatch(r"==([\w.+-]+)", spec_s.replace(" ", ""))
            deps.append(Dependency("PyPI", _norm_py(name), mm.group(1) if mm else None, spec_s,
                                   bool(mm), manifest, dev))
    return deps


def parse_package_json(text: str, manifest: str) -> list[Dependency]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    deps = []
    for section, dev in (("dependencies", False), ("devDependencies", True)):
        for name, spec in (data.get(section) or {}).items():
            spec_s = str(spec)
            exact = spec_s if re.fullmatch(r"\d+\.\d+\.\d+[\w.+-]*", spec_s) else None
            # ^1.2.3 / ~1.2.3: the minimum version is a useful lower bound
            deps.append(Dependency("npm", name, exact, spec_s, exact is not None, manifest, dev))
    return deps


def parse_package_lock(text: str) -> dict[str, str]:
    """name -> resolved version from package-lock v1/v2/v3 (top-level only)."""
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    out: dict[str, str] = {}
    for key, info in (data.get("packages") or {}).items():
        if key.startswith("node_modules/") and key.count("node_modules/") == 1 and isinstance(info, dict):
            if info.get("version"):
                out[key[len("node_modules/"):]] = info["version"]
    for name, info in (data.get("dependencies") or {}).items():
        if isinstance(info, dict) and info.get("version") and name not in out:
            out[name] = info["version"]
    return out


MANIFEST_NAMES = {"requirements.txt", "requirements-dev.txt", "requirements_dev.txt",
                  "pyproject.toml", "pipfile", "package.json"}


def is_manifest(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1].lower()
    return name in MANIFEST_NAMES or (name.startswith("requirements") and name.endswith(".txt"))


def collect(root: Path, rel_paths: list[str]) -> tuple[list[Dependency], list[str]]:
    """Parse every manifest found. Returns (dependencies, lockfiles found)."""
    deps: list[Dependency] = []
    lockfiles: list[str] = []
    all_files = set(rel_paths)
    for rel in sorted(rel_paths):
        name = rel.rsplit("/", 1)[-1].lower()
        path = root / rel
        if name in {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock"}:
            lockfiles.append(rel)
        if not is_manifest(rel):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")[:2_000_000]
        except OSError:
            continue
        if name.startswith("requirements"):
            found = parse_requirements(text, rel)
            if "dev" in name:
                for d in found:
                    d.dev = True
            deps += found
        elif name == "pyproject.toml":
            deps += parse_pyproject(text, rel)
        elif name == "pipfile":
            deps += parse_pipfile(text, rel)
        elif name == "package.json":
            pj = parse_package_json(text, rel)
            lock_rel = (rel.rsplit("/", 1)[0] + "/" if "/" in rel else "") + "package-lock.json"
            lock = {}
            lock_path = root / lock_rel
            if lock_rel in all_files or lock_path.is_file():
                try:
                    lock = parse_package_lock(lock_path.read_text(encoding="utf-8", errors="replace")[:20_000_000])
                except OSError:
                    lock = {}
            for d in pj:
                if d.name in lock:
                    d.version, d.pinned = lock[d.name], True
            deps += pj
    return deps, lockfiles
