"""Index a project once and persist the result (files, symbols,
relationships, routes, dependencies, FTS5 chunks)."""
from __future__ import annotations

import posixpath
import re
from dataclasses import asdict
from pathlib import Path, PurePosixPath

from app import db
from app.indexer.common import (AUTH_PATH_RE, OWNERSHIP_RE, RATE_LIMIT_RE, Call, FileIndex, Import,
                                Route, Symbol, finalize_authz)
from app.indexer.js_index import index_js
from app.indexer.python_index import index_python
from app.ingest.workspace import FileRecord, read_text

JS_EXT = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}
CHUNK_MAX_LINES = 80


def _serialize_file_index(fi: FileIndex) -> str:
    data = asdict(fi)
    data["db_symbols"] = sorted(fi.db_symbols)
    return db.dumps(data)


def _deserialize_file_index(data: str) -> FileIndex | None:
    raw = db.loads(data)
    if not isinstance(raw, dict):
        return None
    if not isinstance(raw.get("facts", {}), dict):
        return None
    try:
        return FileIndex(
            path=raw["path"], language=raw["language"],
            symbols=[Symbol(**item) for item in raw.get("symbols", [])],
            imports=[Import(**item) for item in raw.get("imports", [])],
            calls=[Call(**item) for item in raw.get("calls", [])],
            routes=[Route(**item) for item in raw.get("routes", [])],
            db_symbols=set(raw.get("db_symbols", [])), facts=raw.get("facts", {}),
            parse_error=raw.get("parse_error"),
        )
    except (KeyError, TypeError, ValueError):
        return None


def _remove_chunks(conn, project_id: int, paths: set[str]) -> None:
    for path in paths:
        rows = conn.execute("SELECT id, file, symbol, text FROM chunks WHERE project_id=? AND file=?",
                            (project_id, path)).fetchall()
        for row in rows:
            fts_file = row["file"].replace("/", " ").replace(".", " ") + " " + row["file"]
            conn.execute("INSERT INTO chunks_fts(chunks_fts, rowid, text, file, symbol) "
                         "VALUES('delete', ?, ?, ?, ?)",
                         (row["id"], row["text"], fts_file, row["symbol"] or ""))
        conn.execute("DELETE FROM chunks WHERE project_id=? AND file=?", (project_id, path))


def _py_module_map(paths: list[str]) -> dict[str, str]:
    mods = {}
    for p in paths:
        if not p.endswith(".py"):
            continue
        parts = p[:-3].split("/")
        if parts[-1] == "__init__":
            parts = parts[:-1]
        if not parts:
            continue
        mods.setdefault(".".join(parts), p)
        if parts[0] in ("src", "lib") and len(parts) > 1:
            mods.setdefault(".".join(parts[1:]), p)
    return mods


def _resolve_py(fi: FileIndex, imp, mods: dict[str, str]) -> list[tuple[str | None, str]]:
    """Return [(resolved file or None, raw module name)]."""
    if imp.level:
        pkg = fi.path.split("/")[:-1]
        if imp.level > 1:
            pkg = pkg[: len(pkg) - (imp.level - 1)]
        base = ".".join(pkg + ([imp.module] if imp.module else []))
    else:
        base = imp.module
    out = []
    candidates = [f"{base}.{n}" for n in imp.names if n != "*"] + [base] if base else \
        [".".join(fi.path.split("/")[:-1] + [n]) for n in imp.names]
    for c in candidates:
        c = c.strip(".")
        if c in mods:
            out.append((mods[c], c))
    if not out:
        # unique suffix match (e.g. running from a sub-folder)
        hits = [f for m, f in mods.items() if base and (m.endswith("." + base) or m == base)]
        if len(set(hits)) == 1:
            out.append((hits[0], base))
    if not out:
        out.append((None, (base or "").split(".")[0] if not imp.level else base))
    return out


def _resolve_js(fi: FileIndex, module: str, paths: set[str]) -> str | None:
    if not module.startswith("."):
        return None
    base = posixpath.normpath(posixpath.join(posixpath.dirname(fi.path), module))
    for cand in [base, *(base + e for e in JS_EXT), *(f"{base}/index{e}" for e in JS_EXT)]:
        if cand in paths:
            return cand
    return None


def _ext_package(module: str) -> str:
    if module.startswith("@"):
        return "/".join(module.split("/")[:2])
    return module.split("/")[0]


def index_project(project_id: int, root: Path, records: list[FileRecord], roles: dict[str, str],
                  deps, progress=None) -> dict:
    """Index and persist. Returns a summary for the pipeline/coverage."""
    conn = db.get_conn()
    analyzed = [r for r in records if r.analyzed]
    paths = {r.path for r in analyzed}
    records_by_path = {r.path: r for r in analyzed}
    old_files = {r["path"]: dict(r) for r in conn.execute(
        "SELECT id, path, language, sha256, analyzed FROM files WHERE project_id=?", (project_id,))}
    old_indexes = {r["path"]: dict(r) for r in conn.execute(
        "SELECT path, sha256, language, data FROM file_indexes WHERE project_id=?", (project_id,))}
    changed_paths: set[str] = set()
    reused_files = 0
    mods = _py_module_map(sorted(paths))
    indexes: dict[str, FileIndex] = {}
    texts: dict[str, str] = {}
    parse_errors = {}
    for r in analyzed:
        old = old_files.get(r.path)
        unchanged = bool(old and old["analyzed"] and old["sha256"] == r.sha256
                         and old["language"] == r.language)
        suffix = PurePosixPath(r.path).suffix.lower()
        parseable = r.language == "Python" or suffix in JS_EXT
        if unchanged and parseable:
            cached = old_indexes.get(r.path)
            fi = _deserialize_file_index(cached["data"]) if cached and \
                cached["sha256"] == r.sha256 and cached["language"] == r.language else None
            if fi is not None and fi.path == r.path and fi.language == r.language:
                indexes[r.path] = fi
                if fi.parse_error:
                    parse_errors[r.path] = fi.parse_error
            else:
                unchanged = False
        if unchanged:
            reused_files += 1
            continue
        changed_paths.add(r.path)
        try:
            text = read_text(root, r.path)
        except (OSError, ValueError):
            continue
        texts[r.path] = text
        if r.language == "Python":
            fi = index_python(r.path, text)
        elif suffix in JS_EXT:
            fi = index_js(r.path, text, r.language or "JavaScript")
        else:
            continue
        indexes[r.path] = fi
        if fi.parse_error:
            parse_errors[r.path] = fi.parse_error

    if progress:
        progress("parsed", {"parsed": len(indexes), "reused": reused_files, "parse_errors": parse_errors})

    # ---- roles: files that define routes are route files ---------------------
    for path, fi in indexes.items():
        if fi.routes and roles.get(path) not in ("test",):
            roles[path] = "route" if roles.get(path) != "auth" else "auth"
        elif fi.symbols and any(s.kind == "class" and re.search(r"Model|Base|Schema", s.signature) for s in fi.symbols) \
                and roles.get(path) in ("module", "service"):
            roles[path] = "model"

    # ---- files -------------------------------------------------------------
    file_ids: dict[str, int] = {}
    for r in records:
        values = (r.language, roles.get(r.path, "other") if r.analyzed else None, r.size, r.loc,
                  r.sha256, int(r.analyzed), r.skipped_reason)
        old = old_files.get(r.path)
        if old:
            conn.execute("UPDATE files SET language=?, role=?, size=?, loc=?, sha256=?, analyzed=?, skipped_reason=? "
                         "WHERE id=?", (*values, old["id"]))
            fid = old["id"]
        else:
            fid = conn.execute(
                "INSERT INTO files(project_id, path, language, role, size, loc, sha256, analyzed, skipped_reason) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (project_id, r.path, *values)).lastrowid
        file_ids[r.path] = fid

    removed_paths = set(old_files) - {r.path for r in records}
    inactive_paths = {r.path for r in records if not r.analyzed and old_files.get(r.path, {}).get("analyzed")}
    invalidated_paths = changed_paths | removed_paths | inactive_paths
    _remove_chunks(conn, project_id, invalidated_paths)
    if invalidated_paths:
        marks = ",".join("?" for _ in invalidated_paths)
        conn.execute(f"DELETE FROM file_indexes WHERE project_id=? AND path IN ({marks})",
                     (project_id, *sorted(invalidated_paths)))
    if removed_paths:
        marks = ",".join("?" for _ in removed_paths)
        conn.execute(f"DELETE FROM files WHERE project_id=? AND path IN ({marks})",
                     (project_id, *sorted(removed_paths)))

    conn.execute("DELETE FROM routes WHERE project_id=?", (project_id,))
    conn.execute("DELETE FROM relationships WHERE project_id=?", (project_id,))
    conn.execute("DELETE FROM dependencies WHERE project_id=?", (project_id,))

    # ---- symbols -------------------------------------------------------------
    sym_rows = []
    for path in invalidated_paths:
        if path in file_ids:
            conn.execute("DELETE FROM symbols WHERE project_id=? AND file_id=?", (project_id, file_ids[path]))
    for path, fi in indexes.items():
        if path not in changed_paths:
            continue
        for s in fi.symbols:
            sym_rows.append((project_id, file_ids[path], s.name, s.qualname, s.kind, s.line_start,
                             s.line_end, s.signature, s.doc))
        conn.execute("INSERT OR REPLACE INTO file_indexes(project_id, path, sha256, language, data) "
                     "VALUES (?,?,?,?,?)",
                     (project_id, path, records_by_path[path].sha256, fi.language, _serialize_file_index(fi)))
    if sym_rows:
        conn.executemany("INSERT INTO symbols(project_id, file_id, name, qualname, kind, line_start, line_end, "
                         "signature, doc) VALUES (?,?,?,?,?,?,?,?,?)", sym_rows)

    # ---- imports ---------------------------------------------------------------
    imported_files: dict[str, set[str]] = {p: set() for p in indexes}
    rel_rows = []
    for path, fi in indexes.items():
        for imp in fi.imports:
            if fi.language == "Python":
                for target, raw in _resolve_py(fi, imp, mods):
                    if target and target != path:
                        imported_files[path].add(target)
                        rel_rows.append((project_id, "import", path, None, target, None, raw, imp.line))
                    elif not target and raw:
                        rel_rows.append((project_id, "external", path, None, None, None, raw.split(".")[0], imp.line))
            else:
                target = _resolve_js(fi, imp.module, paths)
                if target:
                    imported_files[path].add(target)
                    rel_rows.append((project_id, "import", path, None, target, None, imp.module, imp.line))
                elif not imp.module.startswith("."):
                    rel_rows.append((project_id, "external", path, None, None, None, _ext_package(imp.module), imp.line))

    # ---- calls (resolved approximately by name) ---------------------------------
    by_name: dict[str, list[tuple[str, str]]] = {}
    db_syms: set[tuple[str, str]] = set()
    for path, fi in indexes.items():
        for s in fi.symbols:
            if s.kind != "class":
                by_name.setdefault(s.name, []).append((path, s.qualname))
        for q in fi.db_symbols:
            db_syms.add((path, q))

    def resolve_call(src_path: str, callee: str) -> tuple[str, str] | None:
        cands = by_name.get(callee)
        if not cands:
            return None
        same = [c for c in cands if c[0] == src_path]
        if same:
            return same[0]
        imported = [c for c in cands if c[0] in imported_files.get(src_path, ())]
        if imported:
            return imported[0]
        return cands[0] if len(cands) == 1 else None

    seen = set()
    for path, fi in indexes.items():
        for c in fi.calls:
            tgt = resolve_call(path, c.callee)
            if not tgt or (tgt[0] == path and tgt[1] == c.src):
                continue
            key = (path, c.src, tgt[0], tgt[1])
            if key in seen:
                continue
            seen.add(key)
            rel_rows.append((project_id, "call", path, c.src, tgt[0], tgt[1], c.callee, c.line))
    conn.executemany("INSERT INTO relationships(project_id, kind, src_file, src_symbol, dst_file, dst_symbol, "
                     "dst_name, line) VALUES (?,?,?,?,?,?,?,?)", rel_rows)

    # ---- routes: prefixes, global middleware, cross-file DB access -------------
    py_global_limit = any(fi.facts.get("global_limit") for fi in indexes.values() if fi.language == "Python")
    js_global_limit = any(fi.facts.get("global_limit") for fi in indexes.values() if fi.language != "Python")
    # flask: register_blueprint(bp, url_prefix=...) in another file
    reg_prefix: dict[str, str] = {}
    for fi in indexes.values():
        for reg in fi.facts.get("registered", []) or []:
            if reg["prefix"]:
                reg_prefix[reg["name"].split(".")[-1]] = reg["prefix"]
    # express: app.use('/api', require('./routes/orders'))
    mount_prefix: dict[str, str] = {}
    mount_mw: dict[str, tuple[str, list[str]]] = {}
    for path, fi in indexes.items():
        for mnt in fi.facts.get("mounts", []) or []:
            tgt = _resolve_js(fi, mnt["module"], paths)
            if tgt:
                mount_prefix[tgt] = mnt["prefix"].rstrip("/")
                mount_mw[tgt] = (path, mnt.get("middleware") or [])
    route_rows = []
    for path, fi in indexes.items():
        for r in fi.routes:
            prefix = ""
            if fi.language == "Python":
                prefix = (fi.facts.get("blueprint_prefix", {}).get(r.router_obj) or "") or reg_prefix.get(r.router_obj, "")
                if r.rate_limit == "missing" and py_global_limit:
                    r.rate_limit = "global"
            else:
                prefix = mount_prefix.get(path, "")
                src_file, mws = mount_mw.get(path, ("", []))
                auth_mw = [m for m in mws if re.search(r"auth|passport|jwt|ensure|protect|verify|login", m, re.I)]
                if auth_mw and r.auth != "required":
                    r.auth = "required"
                    r.auth_evidence = f"router mounted with middleware {', '.join(auth_mw)} in {src_file}"
                if any(RATE_LIMIT_RE.search(m) for m in mws) and r.rate_limit == "missing":
                    r.rate_limit = "route"
                if r.rate_limit == "missing" and js_global_limit:
                    r.rate_limit = "global"
            full = (prefix.rstrip("/") + "/" + r.path.lstrip("/")) if prefix else r.path
            full = full if full.startswith("/") else "/" + full
            # handler calls a DB-touching function defined elsewhere
            via = None
            if not r.db_access:
                for callee in r.handler_calls:
                    tgt = resolve_call(path, callee)
                    if tgt and tgt in db_syms:
                        r.db_access, via = True, f"{tgt[1]}() in {tgt[0]}"
                        break
            local_path, r.path = r.path, full
            finalize_authz(r)
            r.path = local_path
            if via and r.authz == "missing":
                r.authz_evidence += f" (data loaded via {via})"
            route_rows.append((project_id, path, r.line, r.method, full, r.handler, r.framework, r.auth,
                               r.auth_evidence, r.authz, r.authz_evidence, r.rate_limit,
                               db.dumps(r.params), int(r.db_access)))
    conn.executemany("INSERT INTO routes(project_id, file, line, method, path, handler, framework, auth, "
                     "auth_evidence, authz, authz_evidence, rate_limit, params_json, db_access) "
                     "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", route_rows)

    # ---- dependencies ------------------------------------------------------------
    conn.executemany("INSERT INTO dependencies(project_id, ecosystem, name, version, spec, pinned, manifest, dev) "
                     "VALUES (?,?,?,?,?,?,?,?)",
                     [(project_id, d.ecosystem, d.name, d.version, d.spec, int(d.pinned), d.manifest, int(d.dev))
                      for d in deps])

    # ---- chunks + FTS ------------------------------------------------------------
    n_chunks = 0
    for path, text in texts.items():
        lines = text.splitlines()
        if not lines:
            continue
        covered = [False] * (len(lines) + 2)
        chunks = []
        fi = indexes.get(path)
        if fi:
            for s in sorted(fi.symbols, key=lambda s: s.line_start):
                if s.kind == "class" and any(o.qualname.startswith(s.qualname + ".") for o in fi.symbols):
                    # class header only; methods get their own chunks
                    end = min(s.line_end, s.line_start + 15)
                else:
                    end = s.line_end
                for a in range(s.line_start, end + 1, CHUNK_MAX_LINES):
                    b = min(end, a + CHUNK_MAX_LINES - 1)
                    chunks.append((s.qualname, a, b))
                for i in range(s.line_start, end + 1):
                    if i < len(covered):
                        covered[i] = True
        i = 1
        while i <= len(lines):
            if covered[i] or not lines[i - 1].strip():
                i += 1
                continue
            j = i
            while j <= len(lines) and not covered[j] and j - i < 60:
                j += 1
            chunks.append((None, i, j - 1))
            i = j
        for sym, a, b in chunks:
            body = "\n".join(lines[a - 1:b])
            if not body.strip():
                continue
            cid = conn.execute("INSERT INTO chunks(project_id, file, symbol, line_start, line_end, text) "
                               "VALUES (?,?,?,?,?,?)", (project_id, path, sym, a, b, body)).lastrowid
            conn.execute("INSERT INTO chunks_fts(rowid, text, file, symbol) VALUES (?,?,?,?)",
                         (cid, body, path.replace("/", " ").replace(".", " ") + " " + path, sym or ""))
            n_chunks += 1
    conn.commit()
    return {
        "indexed_files": len(indexes), "symbols": conn.execute(
            "SELECT COUNT(*) FROM symbols WHERE project_id=?", (project_id,)).fetchone()[0],
        "routes": conn.execute("SELECT COUNT(*) FROM routes WHERE project_id=?", (project_id,)).fetchone()[0],
        "relationships": conn.execute("SELECT COUNT(*) FROM relationships WHERE project_id=?", (project_id,)).fetchone()[0],
        "chunks": conn.execute("SELECT COUNT(*) FROM chunks WHERE project_id=?", (project_id,)).fetchone()[0],
        "parse_errors": parse_errors, "reused_files": reused_files, "changed_files": len(changed_paths),
    }


def sensitive_auth_route(path: str) -> bool:
    return bool(AUTH_PATH_RE.search(path))


__all__ = ["index_project", "sensitive_auth_route", "OWNERSHIP_RE"]
