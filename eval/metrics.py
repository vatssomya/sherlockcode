"""Scoring helpers for the evaluation harness (pure functions, unit-tested)."""
from __future__ import annotations

from collections import defaultdict

SEVERITIES = ["critical", "high", "medium", "low", "info"]
LINE_TOLERANCE = 3


def match(predictions: list[dict], expected: list[dict], tolerance: int = LINE_TOLERANCE) -> tuple[list, list, list]:
    """Greedy one-to-one matching. A prediction matches an expected item when
    category and file are equal and the line is within ±tolerance.
    Returns (true positives [(pred, exp)], false positives, false negatives)."""
    used_pred = set()
    tps = []
    for e in expected:
        best, best_d = None, None
        for i, p in enumerate(predictions):
            if i in used_pred or p["category"] != e["category"] or p["file"] != e["file"]:
                continue
            d = abs((p.get("line") or 0) - e["line"])
            if d <= tolerance and (best_d is None or d < best_d):
                best, best_d = i, d
        if best is not None:
            used_pred.add(best)
            tps.append((predictions[best], e))
    fps = [p for i, p in enumerate(predictions) if i not in used_pred]
    matched_exp = {id(e) for _, e in tps}
    fns = [e for e in expected if id(e) not in matched_exp]
    return tps, fps, fns


def prf(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f1 = 2 * p * r / (p + r) if p and r else (0.0 if p is not None and r is not None else None)
    return {"tp": tp, "fp": fp, "fn": fn,
            "precision": None if p is None else round(p, 4),
            "recall": None if r is None else round(r, 4),
            "f1": None if f1 is None else round(f1, 4)}


def aggregate(per_case: list[dict], categories: list[str]) -> dict:
    """per_case rows: {config, category, tp, fp, fn} -> metrics per category,
    micro and macro averages."""
    out = {}
    by = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    for row in per_case:
        for cat in categories:
            c = row["by_category"].get(cat)
            if c:
                for k in ("tp", "fp", "fn"):
                    by[cat][k] += c[k]
    cats = {cat: prf(**by[cat]) for cat in categories}
    micro = prf(*(sum(by[c][k] for c in categories) for k in ("tp", "fp", "fn")))
    f1s = [m["f1"] for m in cats.values() if m["f1"] is not None]
    ps = [m["precision"] for m in cats.values() if m["precision"] is not None]
    rs = [m["recall"] for m in cats.values() if m["recall"] is not None]
    out["per_category"] = cats
    out["micro"] = micro
    out["macro"] = {"precision": round(sum(ps) / len(ps), 4) if ps else None,
                    "recall": round(sum(rs) / len(rs), 4) if rs else None,
                    "f1": round(sum(f1s) / len(f1s), 4) if f1s else None}
    return out


def severity_agreement(pairs: list[tuple[str, str]]) -> dict:
    """pairs of (predicted, expected) severities for true positives."""
    if not pairs:
        return {"n": 0, "exact": None, "within_one": None}
    exact = sum(1 for p, e in pairs if p == e)
    within = sum(1 for p, e in pairs if p in SEVERITIES and e in SEVERITIES
                 and abs(SEVERITIES.index(p) - SEVERITIES.index(e)) <= 1)
    return {"n": len(pairs), "exact": round(exact / len(pairs), 4), "within_one": round(within / len(pairs), 4)}
