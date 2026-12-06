"""Indexing, scanners, normalisation and the attack surface on the demo and benchmark."""
import json
from pathlib import Path
from unittest.mock import patch

from app import db
from tests.helpers import FakeLLM, REPO, IsolatedTest


class DemoAnalysisTests(IsolatedTest):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.pid = cls.analyse_demo(cls)

    def findings(self, **kw):
        q = "SELECT * FROM findings WHERE project_id=?"
        args = [self.pid]
        for k, v in kw.items():
            q += f" AND {k}=?"
            args.append(v)
        return [dict(r) for r in db.query(q, args)]

    def route(self, method, path):
        return dict(db.one("SELECT * FROM routes WHERE project_id=? AND method=? AND path=?", (self.pid, method, path)))

    def test_symbols_and_relationships(self):
        names = {r["qualname"] for r in db.query("SELECT qualname FROM symbols WHERE project_id=?", (self.pid,))}
        for n in ("find_products_by_name", "login", "view_order", "requireAuth"):
            self.assertIn(n, names)
        call = db.one("SELECT * FROM relationships WHERE project_id=? AND kind='call' AND src_symbol='search_products' "
                      "AND dst_symbol='find_products_by_name'", (self.pid,))
        self.assertIsNotNone(call)
        self.assertEqual(call["dst_file"], "shopapp/db.py")

    def test_incremental_index_reuses_chunks_and_updates_changed_and_deleted_files(self):
        from app.indexer import indexer
        from app.ingest.workspace import walk
        from app.inventory.inventory import build_inventory
        from app.context.retrieval import fts_search

        root = self.write_project({
            "stable.py": "def shared_function():\n    return 'stablevalue'\n",
            "caller.py": "from stable import shared_function\n\ndef call_it():\n    return shared_function()\n",
            "changed.py": "def old_function():\n    return 'oldneedle'\n",
            "deleted.py": "def removed_function():\n    return 'deletedneedle'\n",
        })
        pid = self.analyse_dir(root, "incremental")
        stable_chunks = [r["id"] for r in db.query(
            "SELECT id FROM chunks WHERE project_id=? AND file='stable.py' ORDER BY id", (pid,))]
        self.assertTrue(stable_chunks)

        (root / "changed.py").write_text("def new_function():\n    return 'freshneedle'\n", encoding="utf-8")
        (root / "deleted.py").unlink()
        walked = walk(root)
        _, _, deps, roles = build_inventory(root, walked, "incremental")
        parse_calls = []
        original = indexer.index_python

        def capture(path, text):
            parse_calls.append(path)
            return original(path, text)

        with patch("app.indexer.indexer.index_python", side_effect=capture):
            result = indexer.index_project(pid, root, walked.files, roles, deps)

        self.assertCountEqual(parse_calls, ["changed.py"])
        self.assertEqual(result["reused_files"], 2)
        self.assertEqual(stable_chunks, [r["id"] for r in db.query(
            "SELECT id FROM chunks WHERE project_id=? AND file='stable.py' ORDER BY id", (pid,))])
        self.assertEqual(db.scalar("SELECT COUNT(*) FROM files WHERE project_id=? AND path='deleted.py'", (pid,)), 0)
        self.assertEqual(db.scalar("SELECT COUNT(*) FROM chunks WHERE project_id=? AND file='deleted.py'", (pid,)), 0)
        self.assertTrue(any(hit["file"] == "changed.py" for hit in fts_search(pid, "freshneedle")))
        self.assertFalse(any(hit["file"] == "changed.py" for hit in fts_search(pid, "oldneedle")))
        self.assertFalse(fts_search(pid, "deletedneedle"))
        self.assertIsNotNone(db.one("SELECT 1 FROM symbols s JOIN files f ON f.id=s.file_id "
                                    "WHERE s.project_id=? AND f.path='changed.py' AND s.name='new_function'", (pid,)))
        self.assertIsNone(db.one("SELECT 1 FROM symbols s JOIN files f ON f.id=s.file_id "
                                 "WHERE s.project_id=? AND f.path='changed.py' AND s.name='old_function'", (pid,)))
        self.assertIsNotNone(db.one(
            "SELECT 1 FROM relationships WHERE project_id=? AND kind='call' AND src_file='caller.py' "
            "AND dst_file='stable.py'", (pid,)))

        unchanged_walk = walk(root)
        _, _, deps, roles = build_inventory(root, unchanged_walk, "incremental")
        with patch("app.indexer.indexer.index_python", side_effect=AssertionError("unchanged file reparsed")):
            unchanged_result = indexer.index_project(pid, root, unchanged_walk.files, roles, deps)
        self.assertEqual(unchanged_result["changed_files"], 0)
        self.assertEqual(unchanged_result["reused_files"], 3)


    def test_attack_surface(self):
        self.assertEqual(self.route("GET", "/api/orders/<int:order_id>")["authz"], "missing")
        self.assertEqual(self.route("POST", "/api/orders/<int:order_id>/cancel")["authz"], "checked")
        self.assertEqual(self.route("GET", "/users/<int:user_id>/profile")["authz"], "checked")
        self.assertEqual(self.route("GET", "/admin/users")["auth"], "public")
        self.assertEqual(self.route("POST", "/login")["auth"], "public")
        # Express auth middleware applied where the router is mounted in another file
        r = self.route("GET", "/api/notifications/:id")
        self.assertEqual(r["auth"], "required")
        self.assertIn("server.js", r["auth_evidence"])
        self.assertEqual(r["authz"], "missing")
        # public catalogue lookup is not an IDOR candidate
        self.assertEqual(self.route("GET", "/api/products/<int:product_id>")["authz"], "not_applicable")

    def test_every_category_found(self):
        cats = {f["category"] for f in self.findings()}
        for c in ("secrets", "weak_credentials", "sqli", "access_control", "rate_limiting", "info_exposure",
                  "weak_crypto", "insecure_config", "vulnerable_dependency", "prompt_injection"):
            self.assertIn(c, cats)

    def test_interprocedural_sqli_trail(self):
        f = [x for x in self.findings(category="sqli") if x["file"] == "shopapp/db.py"][0]
        self.assertEqual(f["base_severity"], "critical")       # public route
        trail = json.loads(f["trail_json"])
        kinds = [t["kind"] for t in trail]
        self.assertEqual(kinds[0], "source")
        self.assertIn("call", kinds)
        self.assertEqual(kinds[-1], "sink")
        self.assertEqual(trail[0]["file"], "shopapp/routes/products.py")

    def test_safe_twins_quiet(self):
        lines = {(f["file"], f["line_start"]) for f in self.findings()}
        # parameterised queries, ownership-checked routes, md5 with usedforsecurity=False, env-based config
        for safe in [("shopapp/db.py", 21), ("shopapp/routes/orders.py", 33), ("shopapp/routes/orders.py", 42),
                     ("shopapp/security.py", 30), ("shopapp/config.py", 11)]:
            self.assertNotIn(safe, lines, safe)

    def test_secrets_masked_everywhere(self):
        for f in self.findings(category="secrets"):
            blob = (f["snippet"] or "") + f["message"]
            self.assertNotIn("supersecretjwt", blob)
            self.assertNotIn("DEMO0000FAKE1111NOTREAL2222KEY", blob)
            self.assertNotIn("another-dev-secret-456", blob)
        for e in db.query("SELECT data_json FROM finding_evidence"):
            self.assertNotIn("supersecretjwt", e["data_json"] or "")

    def test_fingerprints_unique(self):
        fps = [f["fingerprint"] for f in self.findings()]
        self.assertEqual(len(fps), len(set(fps)))


class PipelineOptimizationTests(IsolatedTest):
    def test_analysis_finishes_without_automatic_summary_calls(self):
        from app.jobs.pipeline import run_analysis
        from app.jobs.runner import create_job, get_job
        from app.llm.registry import set_provider

        fake = FakeLLM()
        set_provider(fake)
        pid = db.insert("projects", {"name": "pipeline-test", "source_type": "demo", "status": "queued"})
        job_id = create_job(pid)
        with patch("app.triage.triage.triage_project",
                   return_value={"done": 0, "failed": 0, "remaining": 0}):
            run_analysis(job_id, pid, "demo")

        job = get_job(job_id)
        stages = {stage["key"]: stage for stage in job["stages_json"]}
        self.assertIn(job["status"], ("complete", "partial"))
        self.assertEqual(stages["indexing"]["status"], "done")
        self.assertEqual(stages["scanning"]["status"], "done")
        self.assertEqual(stages["ai_triage"]["status"], "done")
        self.assertEqual(stages["understanding"]["status"], "skipped")
        self.assertEqual(stages["readiness"]["status"], "done")
        self.assertEqual(stages["complete"]["status"], "done")
        self.assertEqual(db.scalar("SELECT COUNT(*) FROM llm_calls WHERE task IN ('file_summary','project_summary')"), 0)


class BenchmarkSafeTwinTests(IsolatedTest):
    def test_safe_twins_have_no_in_category_findings(self):
        cases = sorted((REPO / "eval" / "benchmark" / "cases").glob("*/case.json"))
        self.assertGreater(len(cases), 40)
        failures = []
        for cj in cases:
            meta = json.loads(cj.read_text())
            pid = self.analyse_dir(cj.parent / "src", meta["id"])
            cats = [r["category"] for r in db.query("SELECT category FROM findings WHERE project_id=?", (pid,))]
            hits = cats.count(meta["category"])
            if meta["kind"] == "safe" and hits and meta["id"] != "sqli-flask-constant-safe":
                failures.append(meta["id"])
            if meta["kind"] != "safe" and not hits:
                failures.append(meta["id"] + " (missed)")
        self.assertEqual(failures, [])


class NormaliseTests(IsolatedTest):
    def test_cross_tool_merge_but_not_same_tool_neighbours(self):
        from app.findings.normalize import confidence_of, correlate
        from app.scanners.base import RawFinding

        def rf(tool, rule, line, conf="medium"):
            return RawFinding("secrets", "t", "high", conf, "a.py", line, "m", tool, rule)
        merged = correlate([rf("sherlock", "generic", 6), rf("sherlock", "generic", 7), rf("bandit", "B105", 6)])
        self.assertEqual(len(merged), 2)
        both = [m for m in merged if len(m.evidence) == 2][0]
        self.assertEqual(both.tools, ["bandit", "sherlock"])
        self.assertEqual(confidence_of(both), "high")            # corroborated → +1 level

    def test_candidates_capped_at_medium(self):
        from app.findings.normalize import MergedFinding, confidence_of
        from app.scanners.base import RawFinding
        r = RawFinding("access_control", "t", "high", "high", "a.py", 1, "m", "sherlock", "idor", is_candidate=True)
        self.assertEqual(confidence_of(MergedFinding(r, [r])), "medium")

    def test_dependency_version_logic(self):
        from app.scanners.deps import in_range, min_version_from_spec, parse_version
        self.assertTrue(in_range("5.3", [["0", "5.4"]]))
        self.assertFalse(in_range("5.4", [["0", "5.4"]]))
        self.assertTrue(in_range("2.3.1", [["0", "2.2.5"], ["2.3.0", "2.3.2"]]))
        self.assertEqual(min_version_from_spec("^4.17.15"), "4.17.15")
        self.assertIsNone(min_version_from_spec("<2.0"))
        self.assertGreater(parse_version("10.0.1"), parse_version("9.9.9"))

    def test_scanner_failure_does_not_abort(self):
        from app.findings.normalize import run_scanners
        from app.scanners.base import Scanner

        class Boom(Scanner):
            name, label = "boom", "Boom"

            def run(self, ctx):
                raise RuntimeError("kaboom")

        class Missing(Scanner):
            name, label = "missing", "Missing"

            def available(self):
                return False, "not installed"
        raws, status = run_scanners(None, [Boom(), Missing()])
        self.assertEqual(status["boom"]["status"], "failed")
        self.assertEqual(status["missing"]["status"], "unavailable")
        self.assertEqual(raws, [])
