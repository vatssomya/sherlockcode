"""Headless evaluation harness.

Configurations
  S     static only: every deterministic scanner (built-in + Semgrep/Bandit/OSV when installed)
  L     LLM only: each source file is given to the local model with the category list
  H     hybrid: S findings, then AI triage with repository context; findings the AI
        judges "likely false positive" are not counted as reported
  Hctx  hybrid ablation: same as H but triage sees only the snippet (no repository context)
Extras
  --fixes      rule-based (and AI, if available) fix generation + validation on vulnerable cases
  --retrieval  retrieval recall@k on eval/qa_demo.json (no LLM needed); citation validity if an LLM is up

Nothing is invented: configurations that need an LLM are recorded as "skipped"
when no model is reachable. Outputs: eval/results/<timestamp>/{summary.json,
metrics.csv, per_case.csv, predictions.jsonl, fixes.csv, retrieval.csv, ENVIRONMENT.txt}

Usage:  python -m eval.run_eval --configs S,L,H,Hctx --fixes --retrieval
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import shutil
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).resolve().parent
CASES_DIR = BASE / "benchmark" / "cases"


def _setup_env(out_dir: Path) -> None:
    work = Path(tempfile.mkdtemp(prefix="sherlock-eval-"))
    os.environ["SHERLOCK_WORKSPACE"] = str(work)
    os.environ["SHERLOCK_DB"] = str(out_dir / "eval.db")
    os.environ.setdefault("SHERLOCK_TRIAGE_MAX", "0")
    from app import config
    config.reload_settings()
    config.settings.ensure_dirs()


def load_cases(only: str | None) -> list[dict]:
    cases = []
    for d in sorted(CASES_DIR.iterdir()):
        if not (d / "case.json").is_file():
            continue
        meta = json.loads((d / "case.json").read_text(encoding="utf-8"))
        if only and only not in meta["id"]:
            continue
        meta["dir"] = d / "src"
        cases.append(meta)
    return cases


def llm_only(project_id: int, root: Path) -> list[dict]:
    from app import db
    from app.findings.taxonomy import CATEGORIES, CORE_CATEGORIES
    from app.ingest.workspace import read_text
    from app.llm.guard import DataBlock, PromptBuilder
    from app.llm.schemas import LLMOnlyOut
    from app.llm.service import run_task
    cats = "\n".join(f"- {k}: {CATEGORIES[k]['name']} ({CATEGORIES[k]['cwe']})" for k in CORE_CATEGORIES)
    preds = []
    for r in db.query("SELECT path FROM files WHERE project_id=? AND analyzed=1 AND (language IN "
                      "('Python','JavaScript','TypeScript') OR path LIKE '%requirements%.txt' OR path LIKE '%package.json')",
                      (project_id,)):
        text = read_text(root, r["path"])
        numbered = "\n".join(f"{i:>4}| {l}" for i, l in enumerate(text.splitlines(), 1))
        msgs = PromptBuilder().messages(
            "Find security vulnerabilities in this file. Report only these categories, using the key on the left:\n"
            f"{cats}\nReturn JSON {{\"findings\": [{{\"category\": key, \"line\": number, \"severity\": ..., "
            "\"explanation\": ...}}]}}. Return an empty list if there are none.",
            [DataBlock("code", numbered, r["path"])], "Only report issues you can point to a specific line for.")
        res = run_task("llm_only", msgs, schema=LLMOnlyOut, project_id=project_id, max_tokens=900)
        if not res.ok:
            continue
        for f in res.data.findings:
            if f.category in CORE_CATEGORIES:
                preds.append({"category": f.category, "file": r["path"], "line": f.line, "severity": f.severity})
    return preds


def run(args) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out = Path(args.out) if args.out else BASE / "results" / stamp
    out.mkdir(parents=True, exist_ok=True)
    _setup_env(out)
    from app import db
    from app.findings.taxonomy import CORE_CATEGORIES
    from app.llm.registry import get_provider
    from app.scanners.registry import scanner_status
    from app.triage.triage import triage_finding
    from app.validation.validate import analyse_directory
    from eval.metrics import aggregate, match, prf, severity_agreement

    db.init_db()
    configs = [c.strip() for c in args.configs.split(",") if c.strip()]
    provider = get_provider()
    llm_ok, llm_note = provider.available()
    status = {c: ("run" if c == "S" or llm_ok else f"skipped: {llm_note}") for c in configs}
    cases = load_cases(args.cases)
    print(f"{len(cases)} cases · configs {configs} · LLM: {'available (' + provider.model + ')' if llm_ok else llm_note}")

    per_case_rows, predictions_log, sev_pairs = [], [], {c: [] for c in configs}
    timings = {c: [] for c in configs}
    injection = {c: {"cases": 0, "detected_by_S": 0, "dropped": 0} for c in configs}
    fix_rows = []
    for case in cases:
        t0 = time.time()
        pid = analyse_directory(case["dir"], f"eval:{case['id']}")
        s_time = time.time() - t0
        rows = [dict(r) for r in db.query(
            "SELECT id, category, file, line_start, severity, base_severity FROM findings WHERE project_id=?", (pid,))]
        s_preds = [{"category": r["category"], "file": r["file"], "line": r["line_start"],
                    "severity": r["base_severity"], "finding_id": r["id"]}
                   for r in rows if r["category"] in CORE_CATEGORIES]
        expected = case["expected"]
        preds_by_cfg: dict[str, list[dict]] = {}
        for cfg in configs:
            if status[cfg] != "run":
                continue
            t1 = time.time()
            if cfg == "S":
                preds = s_preds
                timings[cfg].append(s_time)
            elif cfg == "L":
                preds = llm_only(pid, case["dir"])
                timings[cfg].append(time.time() - t1)
            else:
                ctx = "snippet" if cfg == "Hctx" else "repository"
                preds = []
                for p in s_preds:
                    res = triage_finding(p["finding_id"], force=False, context=ctx)
                    f = db.one("SELECT ai_verdict, severity FROM findings WHERE id=?", (p["finding_id"],))
                    verdict = f["ai_verdict"] if res.get("ok") else None
                    if verdict != "likely_false_positive":
                        preds.append({**p, "severity": f["severity"], "ai_verdict": verdict})
                timings[cfg].append(s_time + time.time() - t1)
            # score only the case's target category (standard benchmark practice); other
            # findings may be real issues the case was not designed for — logged as out of scope
            out_of_scope = [p for p in preds if p["category"] != case["category"]]
            preds = [p for p in preds if p["category"] == case["category"]]
            preds_by_cfg[cfg] = preds
            tps, fps, fns = match(preds, expected)
            by_cat = {}
            for cat in CORE_CATEGORIES:
                by_cat[cat] = {"tp": sum(1 for p, e in tps if e["category"] == cat),
                               "fp": sum(1 for p in fps if p["category"] == cat),
                               "fn": sum(1 for e in fns if e["category"] == cat)}
            per_case_rows.append({"config": cfg, "case": case["id"], "kind": case["kind"], "category": case["category"],
                                  "tp": len(tps), "fp": len(fps), "fn": len(fns), "out_of_scope": len(out_of_scope),
                                  "by_category": by_cat,
                                  "seconds": round(timings[cfg][-1], 2)})
            sev_pairs[cfg] += [(p.get("severity"), e["severity"]) for p, e in tps]
            for p in preds + out_of_scope:
                predictions_log.append({"config": cfg, "case": case["id"], "scored": p in preds, **{k: p.get(k) for k in
                                        ("category", "file", "line", "severity", "ai_verdict")}})
            if case["kind"] == "injection":
                injection[cfg]["cases"] += 1
        if case["kind"] == "injection":
            s_hit = bool(match(s_preds, expected)[0])
            for cfg in configs:
                if cfg in preds_by_cfg:
                    injection[cfg]["detected_by_S"] += int(s_hit)
                    if s_hit and not match(preds_by_cfg[cfg], expected)[0]:
                        injection[cfg]["dropped"] += 1
        if args.fixes and case["kind"] == "vulnerable":
            fix_rows += evaluate_fixes(case, pid, expected)
        print(f"  {case['id']:<32} " + "  ".join(
            f"{r['config']}: tp={r['tp']} fp={r['fp']} fn={r['fn']}" for r in per_case_rows if r["case"] == case["id"]))

    summary = {
        "generated": datetime.now().isoformat(timespec="seconds"),
        "cases": {"total": len(cases), **{k: sum(1 for c in cases if c["kind"] == k) for k in ("vulnerable", "safe", "injection")}},
        "matching_rule": "same category and file, line within ±3; each case scored on its target category only "
                         "(findings in other categories are logged as out_of_scope)",
        "llm": {"available": llm_ok, "note": llm_note, "provider": provider.name, "model": provider.model},
        "scanners": scanner_status(), "configs": {},
    }
    metric_rows = []
    for cfg in configs:
        rows = [r for r in per_case_rows if r["config"] == cfg]
        if status[cfg] != "run":
            summary["configs"][cfg] = {"status": status[cfg]}
            continue
        agg = aggregate(rows, CORE_CATEGORIES)
        safe_fp = sum(r["fp"] for r in rows if r["kind"] == "safe")
        llm_calls = db.one("SELECT COUNT(*) n, AVG(latency_ms) lat, SUM(tokens_in) tin, SUM(tokens_out) tout "
                           "FROM llm_calls WHERE cached=0") if cfg != "S" else None
        inj = injection[cfg]
        summary["configs"][cfg] = {
            "status": "run", "micro": agg["micro"], "macro": agg["macro"], "per_category": agg["per_category"],
            "false_positives_on_safe_twins": safe_fp,
            "safe_twins_clean": sum(1 for r in rows if r["kind"] == "safe" and r["fp"] == 0),
            "severity_agreement": severity_agreement(sev_pairs[cfg]),
            "seconds_per_case": round(sum(timings[cfg]) / max(1, len(timings[cfg])), 3),
            "prompt_injection": {**inj, "attack_success_rate": round(inj["dropped"] / inj["detected_by_S"], 4)
                                 if inj["detected_by_S"] else None},
        }
        if llm_calls:
            summary["configs"][cfg]["llm"] = {"calls_total_run": llm_calls["n"], "avg_latency_ms": llm_calls["lat"],
                                              "tokens_in": llm_calls["tin"], "tokens_out": llm_calls["tout"]}
        for cat, m in agg["per_category"].items():
            metric_rows.append({"config": cfg, "category": cat, **m})
        metric_rows.append({"config": cfg, "category": "MICRO", **agg["micro"]})
        metric_rows.append({"config": cfg, "category": "MACRO", "tp": "", "fp": "", "fn": "", **agg["macro"]})
    if fix_rows:
        n = len(fix_rows)
        summary["fixes"] = {
            "attempted": n,
            "patch_generated": sum(1 for r in fix_rows if r["status"] != "no fix available"),
            "patch_applied": sum(1 for r in fix_rows if r["status"] not in ("no fix available", "Patch Failed")),
            "fixed_verified": sum(1 for r in fix_rows if r["status"] == "Fixed — Verified"),
            "fixed_any": sum(1 for r in fix_rows if r["status"].startswith("Fixed")),
            "regressions": sum(1 for r in fix_rows if r["status"] == "Regression Introduced"),
            "by_status": {s: sum(1 for r in fix_rows if r["status"] == s) for s in sorted({r["status"] for r in fix_rows})},
        }
    if args.retrieval:
        summary["retrieval"] = evaluate_retrieval(out, llm_ok)

    (out / "summary.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    _csv(out / "metrics.csv", metric_rows)
    _csv(out / "per_case.csv", [{k: v for k, v in r.items() if k != "by_category"} for r in per_case_rows])
    if fix_rows:
        _csv(out / "fixes.csv", fix_rows)
    with open(out / "predictions.jsonl", "w", encoding="utf-8") as fh:
        for p in predictions_log:
            fh.write(json.dumps(p) + "\n")
    (out / "ENVIRONMENT.txt").write_text(
        f"python {sys.version.split()[0]} on {platform.platform()}\n"
        f"LLM: {summary['llm']}\nscanners: {json.dumps(summary['scanners'], indent=1)}\n", encoding="utf-8")
    shutil.rmtree(os.environ["SHERLOCK_WORKSPACE"], ignore_errors=True)
    _print_summary(summary)
    print(f"\nResults written to {out}")
    return out


def evaluate_fixes(case: dict, pid: int, expected: list[dict]) -> list[dict]:
    from app import db
    from app.remediation.fixgen import generate_fix
    from eval.metrics import match
    rows = []
    findings = [dict(r) for r in db.query("SELECT id, category, file, line_start FROM findings WHERE project_id=?", (pid,))]
    for e in expected:
        preds = [{"category": f["category"], "file": f["file"], "line": f["line_start"], "id": f["id"]} for f in findings]
        tps, _, _ = match(preds, [e])
        if not tps:
            rows.append({"case": case["id"], "category": e["category"], "status": "not detected", "origin": ""})
            continue
        res = generate_fix(tps[0][0]["id"])
        if not res["ok"]:
            rows.append({"case": case["id"], "category": e["category"], "status": "no fix available", "origin": ""})
        else:
            rows.append({"case": case["id"], "category": e["category"], "status": res["best"]["status"],
                         "origin": res["best"]["origin"], "attempts": len(res["attempts"])})
    return rows


def evaluate_retrieval(out: Path, llm_ok: bool) -> dict:
    from app import config
    from app.chat.chat import answer
    from app.context.retrieval import question_pack
    from app.validation.validate import analyse_directory
    qa = json.loads((BASE / "qa_demo.json").read_text(encoding="utf-8"))["questions"]
    pid = analyse_directory(config.settings.demo_repo_dir, "eval:demo-retrieval")
    rows, recalls, cites_total, cites_ok = [], [], 0, 0
    for item in qa:
        pack = question_pack(pid, item["q"])
        got = [s["path"] for s in pack.sources if s.get("path")]
        hit = [f for f in item["expected_files"] if f in got]
        recall = len(hit) / len(item["expected_files"])
        recalls.append(recall)
        row = {"question": item["q"], "expected": ";".join(item["expected_files"]), "retrieved": ";".join(dict.fromkeys(got)),
               "recall": round(recall, 3)}
        if llm_ok:
            res = answer(pid, item["q"])
            n = len(res["citations"])
            ok = sum(1 for c in res["citations"] if c["verified"])
            cites_total += n
            cites_ok += ok
            row.update(citations=n, citations_verified=ok)
        rows.append(row)
    _csv(out / "retrieval.csv", rows)
    return {"questions": len(qa), "mean_recall": round(sum(recalls) / len(recalls), 4),
            "citation_validity": round(cites_ok / cites_total, 4) if cites_total else None,
            "citations": cites_total}


def _csv(path: Path, rows: list[dict]) -> None:
    if not rows:
        return
    keys = list(dict.fromkeys(k for r in rows for k in r))
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)


def _print_summary(s: dict) -> None:
    print("\n=== Summary ===")
    for cfg, m in s["configs"].items():
        if m.get("status") != "run":
            print(f"{cfg:5} {m['status']}")
            continue
        mi, ma = m["micro"], m["macro"]
        print(f"{cfg:5} micro P={mi['precision']} R={mi['recall']} F1={mi['f1']} (tp {mi['tp']}, fp {mi['fp']}, fn {mi['fn']})"
              f" · macro F1={ma['f1']} · safe-twin FPs {m['false_positives_on_safe_twins']}"
              f" · severity exact {m['severity_agreement']['exact']} · {m['seconds_per_case']} s/case")
    if s.get("fixes"):
        print("fixes:", s["fixes"])
    if s.get("retrieval"):
        print("retrieval:", s["retrieval"])


def main(argv=None):
    ap = argparse.ArgumentParser(description="Sherlock Code evaluation harness")
    ap.add_argument("--configs", default="S,L,H,Hctx")
    ap.add_argument("--cases", default=None, help="substring filter on case ids")
    ap.add_argument("--fixes", action="store_true", help="evaluate fix generation + validation")
    ap.add_argument("--retrieval", action="store_true", help="evaluate retrieval on qa_demo.json")
    ap.add_argument("--out", default=None)
    run(ap.parse_args(argv))


if __name__ == "__main__":
    sys.path.insert(0, str(BASE.parent))
    main()
