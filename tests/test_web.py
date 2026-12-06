"""End-to-end HTTP tests on the demo case."""
import io
import re
import time
import zipfile

from app import db
from tests.helpers import IsolatedTest


class WebTests(IsolatedTest):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        from app import create_app
        cls.app = create_app(testing=True)
        cls.client = cls.app.test_client()
        html = cls.client.get("/").get_data(as_text=True)
        cls.token = re.search(r'name="csrf-token" content="([^"]+)"', html).group(1)
        r = cls.client.post("/investigate", data={"source": "demo", "csrf_token": cls.token})
        cls.job = int(r.headers["Location"].rsplit("/", 1)[1])
        for _ in range(120):
            j = cls.client.get(f"/api/jobs/{cls.job}").get_json()
            if j["status"] not in ("queued", "running"):
                break
            time.sleep(0.25)
        cls.jobdata = j
        cls.pid = j["project_id"]

    def H(self):
        return {"X-CSRF-Token": self.token}

    def task(self, url, body):
        tid = self.client.post(url, json=body, headers=self.H()).get_json()["task"]
        for _ in range(400):
            t = self.client.get(f"/api/tasks/{tid}").get_json()
            if t["status"] != "running":
                return t
            time.sleep(0.1)
        self.fail("task timed out")

    def test_pipeline_stages_reflect_backend(self):
        self.assertEqual(self.jobdata["status"], "complete")
        st = {s["key"]: s["status"] for s in self.jobdata["stages_json"]}
        self.assertEqual(st["scanning"], "done")
        self.assertEqual(st["ai_triage"], "skipped")              # no LLM in tests
        self.assertEqual(st["understanding"], "skipped")
        detail = next(s["detail"] for s in self.jobdata["stages_json"] if s["key"] == "understanding")
        self.assertIn("deferred", detail)
        self.assertEqual(st["complete"], "done")
        self.assertTrue(self.jobdata["index_ready"])
        self.assertIn("data-open-assistant", self.client.get(f"/jobs/{self.job}").get_data(as_text=True))

    def test_assistant_handles_index_not_ready(self):
        from app.jobs.runner import create_job

        pid = db.insert("projects", {"name": "Pending", "source_type": "demo", "status": "running"})
        create_job(pid)
        html = self.client.get(f"/cases/{pid}/assistant").get_data(as_text=True)
        self.assertIn("Repository indexing is still running", html)
        self.assertIn('id="chat-q-page" placeholder=', html)
        self.assertIn("disabled", html)
        response = self.client.post(f"/api/cases/{pid}/chat", json={"question": "How does login work?"},
                                    headers=self.H())
        self.assertEqual(response.status_code, 409)

    def test_manual_repository_understanding_runs_as_background_task(self):
        response = self.client.post(f"/api/cases/{self.pid}/understanding", json={}, headers=self.H())
        self.assertEqual(response.status_code, 202)
        task_id = response.get_json()["task"]
        for _ in range(100):
            result = self.client.get(f"/api/tasks/{task_id}").get_json()
            if result["status"] != "running":
                break
            time.sleep(0.05)
        self.assertEqual(result["status"], "done")
        self.assertEqual(result["result"]["completed"], 0)  # app test provider is disabled
        self.assertTrue(result["result"]["failed"])

    def test_all_pages_render(self):
        fid = db.scalar("SELECT id FROM findings WHERE project_id=? ORDER BY priority DESC LIMIT 1", (self.pid,))
        for url in ["/", "/cases", "/toolkit", f"/jobs/{self.job}", f"/cases/{self.pid}", f"/cases/{self.pid}/evidence",
                    f"/findings/{fid}", f"/cases/{self.pid}/attack-surface", f"/cases/{self.pid}/archives",
                    f"/cases/{self.pid}/archives?file=shopapp/db.py&line=16", f"/cases/{self.pid}/casemap",
                    f"/cases/{self.pid}/assistant", f"/cases/{self.pid}/readiness", f"/cases/{self.pid}/reports"]:
            r = self.client.get(url)
            self.assertEqual(r.status_code, 200, url)
            self.assertIn("Content-Security-Policy", r.headers)

    def test_case_page_contents(self):
        html = self.client.get(f"/cases/{self.pid}").get_data(as_text=True)
        self.assertIn("Most urgent evidence", html)
        self.assertIn("Analysis coverage", html)
        self.assertIn("Critical", html)

    def test_finding_page_shows_trail_and_masks_secret(self):
        fid = db.scalar("SELECT id FROM findings WHERE project_id=? AND category='sqli' AND file='shopapp/db.py'", (self.pid,))
        html = self.client.get(f"/findings/{fid}").get_data(as_text=True)
        self.assertIn("Follow the trail", html)
        self.assertIn("Where the input enters", html)
        sid = db.scalar("SELECT id FROM findings WHERE project_id=? AND file='shopapp/config.py' AND line_start=7", (self.pid,))
        self.assertNotIn("supersecretjwt", self.client.get(f"/findings/{sid}").get_data(as_text=True))

    def test_csrf_required(self):
        fid = db.scalar("SELECT id FROM findings WHERE project_id=? LIMIT 1", (self.pid,))
        self.assertEqual(self.client.post(f"/api/findings/{fid}/status", json={"status": "resolved"}).status_code, 400)
        r = self.client.post(f"/api/findings/{fid}/status", json={"status": "false_positive"}, headers=self.H())
        self.assertEqual(r.status_code, 200)
        self.client.post(f"/api/findings/{fid}/status", json={"status": "open"}, headers=self.H())

    def test_api_graph_trail_search_file(self):
        g = self.client.get(f"/api/cases/{self.pid}/graph").get_json()
        self.assertTrue(any(e["kind"] == "http" for e in g["edges"]))
        self.assertTrue(any(n["id"] == "db:database" for n in g["nodes"]))
        rid = db.scalar("SELECT id FROM routes WHERE project_id=? AND path='/api/products'", (self.pid,))
        t = self.client.get(f"/api/cases/{self.pid}/trail/{rid}").get_json()
        self.assertEqual(t["tree"]["children"][0]["symbol"], "find_products_by_name")
        hits = self.client.get(f"/api/cases/{self.pid}/search?q=password").get_json()
        self.assertTrue(hits)
        f = self.client.get(f"/api/cases/{self.pid}/file?path=shopapp/db.py").get_json()
        self.assertIn("find_products_by_name", f["content"])
        self.assertIn("shopapp/routes/products.py", f["facts"]["used_by"])
        self.assertEqual(self.client.get(f"/api/cases/{self.pid}/file?path=../../etc/passwd").status_code, 404)

    def test_chat_fix_and_report_via_api(self):
        t = self.task(f"/api/cases/{self.pid}/chat", {"question": "Which files depend on db.py?"})
        self.assertEqual(t["status"], "done")
        self.assertIn('class="cite"', t["result"]["html"])
        fid = db.scalar("SELECT id FROM findings WHERE project_id=? AND category='insecure_config' AND file='app.py'", (self.pid,))
        t = self.task(f"/api/findings/{fid}/fix", {"mode": "auto"})
        self.assertEqual(t["result"]["best"]["status"], "Fixed — Verified")
        pid_ = t["result"]["best"]["patch_id"]
        diff = self.client.get(f"/api/patches/{pid_}/diff")
        self.assertIn("FLASK_DEBUG", diff.get_data(as_text=True))
        r = self.client.post(f"/api/cases/{self.pid}/reports", json={}, headers=self.H()).get_json()
        resp = self.client.get(f"/cases/{self.pid}/reports/{r['ids']['html']}")
        html = resp.get_data(as_text=True)
        resp.close()
        self.assertIn("Executive summary", html)
        for secret in ("supersecretjwt", "DEMO0000FAKE1111NOTREAL2222KEY", "another-dev-secret-456"):
            self.assertNotIn(secret, html)

    def test_zip_upload_and_bad_inputs(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("mini/app.py", "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n")
        r = self.client.post("/investigate", data={"source": "zip", "csrf_token": self.token,
                                                   "zipfile": (io.BytesIO(buf.getvalue()), "mini.zip")},
                             content_type="multipart/form-data")
        self.assertEqual(r.status_code, 302)
        self.assertIn("/jobs/", r.headers["Location"])
        job = int(r.headers["Location"].rsplit("/", 1)[1])
        for _ in range(120):
            j = self.client.get(f"/api/jobs/{job}").get_json()
            if j["status"] not in ("queued", "running"):
                break
            time.sleep(0.25)
        self.assertEqual(j["status"], "complete")
        mini = db.query("SELECT category FROM findings WHERE project_id=?", (j["project_id"],))
        self.assertIn("insecure_config", [m["category"] for m in mini])
        r = self.client.post("/investigate", data={"source": "github", "url": "https://gitlab.com/a/b",
                                                   "csrf_token": self.token}, follow_redirects=True)
        self.assertIn("Only public repository URLs", r.get_data(as_text=True))
        r = self.client.post("/investigate", data={"source": "zip", "csrf_token": self.token,
                                                   "zipfile": (io.BytesIO(b"x"), "evil.exe")},
                             content_type="multipart/form-data", follow_redirects=True)
        self.assertIn("Upload a .zip", r.get_data(as_text=True))

    def test_markdown_renderer_escapes_html(self):
        from app.web.filters import render_md
        out = str(render_md("<script>alert(1)</script> **bold** `a.py:3`\n```\n<b>x</b>\n```", 5))
        self.assertNotIn("<script>", out)
        self.assertIn("&lt;script&gt;", out)
        self.assertIn("<strong>bold</strong>", out)
        self.assertIn('href="/cases/5/archives?file=a.py&line=3"', out)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", out)
