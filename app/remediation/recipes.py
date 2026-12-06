"""Rule-based fix recipes for patterns with a mechanical, well-understood
fix. They make remediation work even when no LLM is available, and act as
a baseline in the evaluation. Each recipe returns search/replace blocks or
None when the code does not match its pattern exactly (then only an AI or
human fix is offered)."""
from __future__ import annotations

import ast
import re

from app import db
from app.ingest.workspace import read_text, src_dir


def _lines(project_id: int, path: str) -> list[str]:
    return read_text(src_dir(project_id), path).splitlines()


def _ensure_python_import(lines: list[str], module: str, path: str) -> dict | None:
    text = "\n".join(lines)
    if re.search(rf"^\s*import\s+{module}\b|^\s*from\s+{module}\s+import", text, re.M):
        return None
    for i, l in enumerate(lines):
        if re.match(r"(import|from)\s+\w", l):
            # the first import line must be unique for an exact single match
            if text.count(l) == 1:
                return {"file": path, "find": l, "replace": f"import {module}\n{l}"}
    if lines and text.count(lines[0]) == 1:
        return {"file": path, "find": lines[0], "replace": f"import {module}\n{lines[0]}"}
    return None


def _placeholder_style(project_id: int) -> str:
    inv = db.loads(db.scalar("SELECT inventory_json FROM projects WHERE id=?", (project_id,)), {}) or {}
    dbs = (inv.get("database_usage") or {}).get("value") or []
    return "%s" if any(d in dbs for d in ("PostgreSQL", "MySQL")) and "SQLite" not in dbs else "?"


def recipe_for(finding: dict) -> tuple[list[dict], str] | None:
    pid, path, line = finding["project_id"], finding["file"], finding["line_start"]
    if not path or not line:
        return None
    try:
        lines = _lines(pid, path)
    except (OSError, ValueError):
        return None
    if line > len(lines):
        return None
    cur = lines[line - 1]
    rules = " ".join(db.loads(finding.get("rule_ids"), []) or [])
    cat = finding["category"]
    py = path.endswith(".py")
    js = path.endswith((".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"))

    if cat == "insecure_config" and py and re.search(r"debug\s*=\s*True", cur):
        new = re.sub(r"debug\s*=\s*True", 'debug=os.environ.get("FLASK_DEBUG") == "1"', cur, count=1)
        blocks = [{"file": path, "find": cur, "replace": new}]
        if (imp := _ensure_python_import(lines, "os", path)):
            blocks.insert(0, imp)
        return blocks, "Debug mode now comes from the FLASK_DEBUG environment variable and is off by default."
    if cat == "insecure_config" and py and re.match(r"\s*DEBUG\s*=\s*True\s*$", cur):
        new = re.sub(r"True\s*$", 'os.environ.get("DEBUG", "0") == "1"', cur)
        blocks = [{"file": path, "find": cur, "replace": new}]
        if (imp := _ensure_python_import(lines, "os", path)):
            blocks.insert(0, imp)
        return blocks, "DEBUG is read from the environment and defaults to off."

    client = "client-side" in (finding.get("title") or "")
    if cat == "secrets" and not client and re.match(
            r"\s*(?:(?:export\s+)?(?:const|let|var)\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*['\"][^'\"]+['\"]\s*;?\s*$", cur):
        m = re.match(r"(\s*)((?:export\s+)?(?:const|let|var)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(['\"])[^'\"]*\4\s*(;?)\s*$", cur)
        if m:
            indent, decl, name, _, semi = m.groups()
            if py:
                blocks = [{"file": path, "find": cur, "replace": f'{indent}{name} = os.environ["{name}"]'}]
                if (imp := _ensure_python_import(lines, "os", path)):
                    blocks.insert(0, imp)
                return blocks, (f"{name} is now read from the environment (the app fails fast if it is missing). "
                                f"Rotate the exposed value: it remains in version history.")
            if js and not decl is None:
                return ([{"file": path, "find": cur, "replace": f"{indent}{decl}{name} = process.env.{name}{semi}"}],
                        f"{name} is now read from process.env. Rotate the exposed value.")

    if cat == "sqli" and py:
        fix = _python_sqli(pid, path, lines, line)
        if fix:
            return fix
    if cat == "sqli" and js:
        m = re.search(r"\.(query|execute)\(\s*`([^`]*)`", cur)
        if m:
            exprs = re.findall(r"\$\{([^}]+)\}", m.group(2))
            sql = re.sub(r"'?\$\{[^}]+\}'?", "?", m.group(2))
            new = cur.replace(f"`{m.group(2)}`", f'"{sql}", [{", ".join(e.strip() for e in exprs)}]', 1)
            return ([{"file": path, "find": cur, "replace": new}],
                    "The query now uses ? placeholders with the values passed separately.")

    if cat == "info_exposure" and py and re.search(r"str\(\w+\)|repr\(\w+\)|traceback\.format_exc\(\)", cur):
        new = re.sub(r"str\(\w+\)|repr\(\w+\)|traceback\.format_exc\(\)", '"An internal error occurred"', cur)
        new = re.sub(r',\s*"type":\s*type\(\w+\)\.__name__', "", new)
        return ([{"file": path, "find": cur, "replace": new}],
                "Clients now receive a generic message. Log the exception server-side (e.g. app.logger.exception).")
    if cat == "info_exposure" and js and re.search(r"\b(err|error|e)\.(stack|message)", cur):
        new = re.sub(r",?\s*stack:\s*\w+\.stack", "", cur)
        new = re.sub(r"\b(err|error|e)\.message\b", '"Request failed"', new)
        if new != cur:
            return ([{"file": path, "find": cur, "replace": new}], "Error details are no longer sent to the client.")

    if cat == "weak_crypto" and py and "random." in cur:
        new = re.sub(r"random\.randint\(\s*(\d+)\s*,\s*(\d+)\s*\)",
                     lambda m: f"secrets.randbelow({int(m.group(2)) - int(m.group(1)) + 1}) + {m.group(1)}", cur)
        new = new.replace("random.choice(", "secrets.choice(")
        if new != cur:
            blocks = [{"file": path, "find": cur, "replace": new}]
            if (imp := _ensure_python_import(lines, "secrets", path)):
                blocks.insert(0, imp)
            return blocks, "Security tokens now come from the cryptographically secure `secrets` module."
    if cat == "weak_crypto" and js and "Math.random()" in cur:
        new = re.sub(r"Math\.random\(\)\.toString\(36\)(\.slice\(\d+\)|\.substring\([\d, ]+\))?", "crypto.randomUUID()", cur)
        if new != cur:
            return ([{"file": path, "find": cur, "replace": new}],
                    "Identifiers now come from crypto.randomUUID() (cryptographically secure).")

    if cat == "vulnerable_dependency":
        ev = db.one("SELECT data_json FROM finding_evidence WHERE finding_id=? LIMIT 1", (finding["id"],))
        data = db.loads(ev["data_json"], {}) if ev else {}
        fixed, pkg = data.get("fixed"), data.get("package")
        if fixed and pkg:
            if path.endswith(".txt"):
                m = re.match(rf"(\s*{re.escape(pkg)}\s*)(==|>=|~=)\s*[\w.]+(.*)$", cur, re.I)
                if m:
                    return ([{"file": path, "find": cur, "replace": f"{m.group(1)}=={fixed}{m.group(3)}"}],
                            f"{pkg} pinned to {fixed}, the first fixed version. Re-test the app after upgrading.")
            if path.endswith("package.json"):
                m = re.search(rf'("{re.escape(pkg)}"\s*:\s*")[^"]*(")', cur)
                if m:
                    return ([{"file": path, "find": cur, "replace": cur[:m.start()] + m.group(1) + fixed + m.group(2) + cur[m.end():]}],
                            f"{pkg} set to {fixed}. Run npm install and re-test; update the lockfile.")
    return None


def _python_sqli(pid, path, lines, line):
    style = _placeholder_style(pid)
    cur = lines[line - 1]
    # 1) execute(f"... '{x}' ...")
    m = re.search(r"\.execute\(\s*f([\"'])(.*?)\1\s*\)", cur)
    if m:
        body = m.group(2)
        exprs = re.findall(r"\{([^{}]+)\}", body)
        if exprs and all(re.fullmatch(r"[\w.\[\]'\"]+", e.strip()) for e in exprs):
            sql = re.sub(r"'?\{[^{}]+\}'?", style, body)
            q = m.group(1)
            params = ", ".join(e.strip() for e in exprs) + ("," if len(exprs) == 1 else "")
            new = cur[:m.start()] + f".execute({q}{sql}{q}, ({params}))" + cur[m.end():]
            return ([{"file": path, "find": cur, "replace": new}],
                    f"The f-string is replaced by a parameterised query ({style} placeholders, values passed "
                    f"separately), so input can no longer change the SQL.")
    # 2) query = "...%s..." % name   ...   .execute(query)   (finding may point at either line)
    assign_re = r"(\s*)(\w+)\s*=\s*([\"'])(.*?)\3\s*%\s*(\(?[^#]+?\)?)\s*$"
    m = re.match(assign_re, cur)
    if not m:
        ex = re.search(r"\.execute\(\s*(\w+)\s*\)", cur)
        if ex:
            for j in range(line - 2, max(-1, line - 17), -1):
                mm = re.match(assign_re, lines[j])
                if mm and mm.group(2) == ex.group(1):
                    m, cur, line = mm, lines[j], j + 1
                    break
    if m:
        indent, var, q, sql, args = m.groups()
        args = args.strip()
        arg_list = [a.strip() for a in args.strip("()").split(",") if a.strip()]
        params, out_sql = [], sql
        holders = re.findall(r"'?%%%s%%'?|'%s'|%s", sql)
        if len(holders) != len(arg_list):
            return None
        for h, a in zip(holders, arg_list):
            if "%%" in h:
                params.append(f'f"%{{{a}}}%"')
            else:
                params.append(a)
            out_sql = out_sql.replace(h, style, 1)
        out_sql = out_sql.replace("%%", "%")
        exec_line = None
        for j in range(line, min(len(lines), line + 15)):
            if re.search(rf"\.execute\(\s*{var}\s*\)", lines[j]):
                exec_line = lines[j]
                break
        if not exec_line or "\n".join(lines).count(exec_line) != 1:
            return None
        new_exec = re.sub(rf"\.execute\(\s*{var}\s*\)", f".execute({var}, ({', '.join(params)},))", exec_line)
        return ([{"file": path, "find": cur, "replace": f"{indent}{var} = {q}{out_sql}{q}"},
                 {"file": path, "find": exec_line, "replace": new_exec}],
                "The query string no longer embeds the value; it is passed as a bound parameter.")
    return None
