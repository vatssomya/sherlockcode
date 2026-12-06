"""Patch application safety, fix recipes, the fix→validate loop and readiness."""
from app import db
from tests.helpers import FakeLLM, IsolatedTest


class PatcherTests(IsolatedTest):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.pid = cls.analyse_demo(cls)

    def test_exact_single_match_and_diff(self):
        from app.remediation.patcher import apply_blocks
        res = apply_blocks(self.pid, [{"file": "shopapp/config.py", "find": "    DEBUG = True",
                                      "replace": "    DEBUG = False"}], "t1")
        self.assertTrue(res.ok, res.error)
        self.assertIn("-    DEBUG = True", res.diff)
        self.assertIn("+    DEBUG = False", res.diff)
        from app.ingest.workspace import src_dir
        self.assertIn("DEBUG = True", (src_dir(self.pid) / "shopapp/config.py").read_text())  # original untouched

    def test_ambiguous_and_missing_text_rejected(self):
        from app.remediation.patcher import apply_blocks
        res = apply_blocks(self.pid, [{"file": "shopapp/db.py", "find": "db = get_db()", "replace": "x"}], "t2")
        self.assertFalse(res.ok)
        self.assertIn("occurs", res.error)
        res = apply_blocks(self.pid, [{"file": "shopapp/db.py", "find": "not in the file", "replace": "x"}], "t3")
        self.assertFalse(res.ok)

    def test_path_escape_and_unknown_files_refused(self):
        from app.remediation.patcher import apply_blocks
        for path in ("../../etc/passwd", "/etc/passwd", "new_file.py", "C:\\Windows\\x.py"):
            res = apply_blocks(self.pid, [{"file": path, "find": "a", "replace": "b"}], "t4")
            self.assertFalse(res.ok, path)

    def test_copied_line_number_prefixes_tolerated(self):
        from app.remediation.patcher import apply_blocks
        res = apply_blocks(self.pid, [{"file": "shopapp/config.py", "find": "  14|     DEBUG = True",
                                      "replace": "  14|     DEBUG = False"}], "t5")
        self.assertTrue(res.ok, res.error)
        self.assertIn("+    DEBUG = False", res.diff)


class FixLoopTests(IsolatedTest):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.pid = cls.analyse_demo(cls)

    def tearDown(self):
        from app.llm.registry import set_provider
        set_provider(None)

    def fid(self, category, file):
        return db.scalar("SELECT id FROM findings WHERE project_id=? AND category=? AND file=? ORDER BY line_start LIMIT 1",
                         (self.pid, category, file))

    def test_rule_fix_sqli_verified(self):
        from app.remediation.fixgen import generate_fix
        res = generate_fix(self.fid("sqli", "shopapp/db.py"), mode="rule")
        self.assertTrue(res["ok"])
        self.assertEqual(res["best"]["status"], "Fixed — Verified")
        names = [s["name"] for s in res["best"]["steps"]]
        self.assertEqual(names[:4], ["Apply patch to disposable copy", "Syntax check (parse only)",
                                     "Targeted re-scan", "Regression scan"])

    def test_ai_patch_retry_then_validation(self):
        """First AI patch does not match the code → retry with feedback → valid patch."""
        from app.llm.registry import set_provider
        from app.remediation.fixgen import generate_fix
        attempts = {"n": 0}

        def fix(messages):
            attempts["n"] += 1
            if attempts["n"] == 1:
                return '{"explanation": "Use env var for debug.", "blocks": [{"file": "app.py", "find": "nonexistent", "replace": "x"}]}'
            assert "did not pass validation" in messages[-1]["content"]
            return ('{"explanation": "Debug now comes from the environment.", "blocks": [{"file": "app.py", '
                    '"find": "    app.run(host=\\"0.0.0.0\\", port=8000, debug=True)", '
                    '"replace": "    app.run(host=\\"0.0.0.0\\", port=8000, debug=False)"}]}')
        set_provider(FakeLLM({"FixOut": fix}))
        res = generate_fix(self.fid("insecure_config", "app.py"), mode="ai")
        self.assertTrue(res["ok"])
        self.assertEqual([a["status"] for a in res["attempts"]], ["Patch Failed", "Fixed — Verified"])

    def test_syntax_error_patch_fails_validation(self):
        from app.llm.registry import set_provider
        from app.remediation.fixgen import generate_fix
        bad = ('{"explanation": "Unbalanced edit for testing.", "blocks": [{"file": "shopapp/config.py", "find": "    DEBUG = True", '
               '"replace": "    DEBUG = (True"}]}')
        set_provider(FakeLLM({"FixOut": bad}))
        res = generate_fix(self.fid("insecure_config", "shopapp/config.py"), mode="ai")
        self.assertEqual(res["attempts"][0]["status"], "Validation Failed")

    def test_cosmetic_patch_is_not_fixed(self):
        from app.llm.registry import set_provider
        from app.remediation.fixgen import generate_fix
        cosmetic = ('{"explanation": "Only changes the comment text.", "blocks": [{"file": "shopapp/routes/orders.py", '
                    '"find": "    # SQL injection via f-string.", "replace": "    # query"}]}')
        set_provider(FakeLLM({"FixOut": cosmetic}))
        res = generate_fix(self.fid("sqli", "shopapp/routes/orders.py"), mode="ai")
        self.assertEqual(res["attempts"][0]["status"], "Not Fixed")

    def test_idor_fix_needs_judgement(self):
        from app.llm.registry import set_provider
        from app.remediation.fixgen import generate_fix
        patch = ('{"explanation": "Check that the order belongs to the user.", "blocks": [{"file": "shopapp/routes/orders.py", '
                 '"find": "    order = get_order(order_id)", '
                 '"replace": "    order = get_order(order_id)\\n    if order is not None and order[\\"user_id\\"] != session[\\"user_id\\"]:\\n        return jsonify({\\"error\\": \\"not found\\"}), 404"}]}')
        set_provider(FakeLLM({"FixOut": patch}))
        res = generate_fix(self.fid("access_control", "shopapp/routes/orders.py"), mode="ai")
        self.assertIn(res["attempts"][0]["status"], ("Fixed — AI Reviewed Only", "Needs Manual Review"))
        self.assertNotEqual(res["attempts"][0]["status"], "Fixed — Verified")

    def test_no_llm_no_recipe_explains_remediation(self):
        from app.remediation.fixgen import generate_fix
        res = generate_fix(self.fid("rate_limiting", "shopapp/routes/auth.py"), mode="auto")
        self.assertFalse(res["ok"])
        self.assertIn("rate limiting", res["error"].lower())


class ReadinessTests(IsolatedTest):
    def test_demo_assessment_is_explainable_and_capped(self):
        from app.readiness.assess import assess_project
        pid = self.analyse_demo()
        a = assess_project(pid)
        scored = [c for c in a["categories"] if c["applicability"] == "applicable" and c["score"] is not None]
        raw = sum(c["score"] * c["weight"] for c in scored) / sum(c["weight"] for c in scored)
        self.assertAlmostEqual(a["raw"], round(raw, 1), places=1)
        self.assertLessEqual(a["overall"], 59)             # critical findings open
        for c in a["categories"]:
            self.assertIn(c["applicability"], ("applicable", "not_applicable", "unknown"))
            if c["applicability"] == "applicable":
                self.assertTrue(c["reason"])
        feats = {f["feature"]: f["status"] for f in a["features"]}
        self.assertEqual(feats["Sign in / Sign up"], "PRESENT")
        self.assertEqual(feats["Privacy policy"], "RECOMMENDED")

    def test_static_site_is_not_told_to_add_login(self):
        from app.readiness.assess import assess_project
        d = self.write_project({"index.html": "<!doctype html><html lang='en'><head><meta name='viewport' content='width=device-width'>"
                                              "<title>Portfolio</title></head><body><img src='me.png' alt='Me'></body></html>",
                                "style.css": "body{}", "README.md": "# Portfolio\nInstall: open index.html\n"})
        a = assess_project(self.analyse_dir(d, "portfolio"))
        cats = {c["key"]: c for c in a["categories"]}
        self.assertEqual(cats["authentication"]["applicability"], "not_applicable")
        self.assertEqual(cats["privacy"]["applicability"], "not_applicable")
        feats = {f["feature"]: f["status"] for f in a["features"]}
        self.assertEqual(feats["Sign in / Sign up"], "NOT APPLICABLE")
        self.assertGreaterEqual(cats["frontend"]["score"], 90)


class MetricsTests(IsolatedTest):
    def test_matching_and_prf(self):
        from eval.metrics import match, prf, severity_agreement
        exp = [{"category": "sqli", "file": "a.py", "line": 10}, {"category": "sqli", "file": "a.py", "line": 40}]
        preds = [{"category": "sqli", "file": "a.py", "line": 12}, {"category": "sqli", "file": "a.py", "line": 25},
                 {"category": "secrets", "file": "a.py", "line": 40}]
        tps, fps, fns = match(preds, exp)
        self.assertEqual((len(tps), len(fps), len(fns)), (1, 2, 1))
        m = prf(1, 2, 1)
        self.assertAlmostEqual(m["precision"], 0.3333, places=3)
        self.assertEqual(m["recall"], 0.5)
        self.assertEqual(severity_agreement([("high", "high"), ("medium", "high")])["within_one"], 1.0)
