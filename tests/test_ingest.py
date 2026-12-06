import io
import os
import stat
import zipfile
from pathlib import Path

from tests.helpers import IsolatedTest


def make_zip(entries, symlink=None, compress=zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compress) as z:
        for name, data in entries.items():
            z.writestr(name, data)
        if symlink:
            info = zipfile.ZipInfo(symlink[0])
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(info, symlink[1])
    return buf.getvalue()


class ZipSafetyTests(IsolatedTest):
    def extract(self, data: bytes, **kw):
        from app.ingest.zipsafe import extract_zip
        src = self._tmp / "in.zip"
        src.write_bytes(data)
        dest = self._tmp / f"out-{len(os.listdir(self._tmp))}"
        args = dict(max_files=100, max_total_bytes=5_000_000, max_file_bytes=1_000_000, max_ratio=100)
        args.update(kw)
        return extract_zip(src, dest, **args), dest

    def test_normal_zip_strips_single_top_folder(self):
        stats, dest = self.extract(make_zip({"proj/app.py": "print(1)\n", "proj/lib/x.py": "x=1\n"}))
        self.assertEqual(stats["extracted"], 2)
        self.assertTrue((dest / "app.py").is_file())
        self.assertTrue((dest / "lib" / "x.py").is_file())

    def test_path_traversal_rejected(self):
        from app.ingest.zipsafe import UnsafeArchive
        with self.assertRaises(UnsafeArchive):
            self.extract(make_zip({"../../evil.py": "x"}))

    def test_absolute_path_rejected(self):
        from app.ingest.zipsafe import UnsafeArchive
        with self.assertRaises(UnsafeArchive):
            self.extract(make_zip({"/etc/passwd": "x"}))
        with self.assertRaises(UnsafeArchive):
            self.extract(make_zip({"C:/windows/x.py": "x"}))

    def test_symlink_entries_skipped(self):
        stats, dest = self.extract(make_zip({"a.py": "x=1\n"}, symlink=("link", "/etc/passwd")))
        self.assertFalse((dest / "link").exists())
        self.assertIn(("link", "symlink (rejected)"), stats["skipped"])

    def test_zip_bomb_ratio_rejected(self):
        from app.ingest.zipsafe import UnsafeArchive
        with self.assertRaises(UnsafeArchive):
            self.extract(make_zip({"big.txt": "0" * 900_000}), max_ratio=50)

    def test_total_size_limit(self):
        from app.ingest.zipsafe import UnsafeArchive
        with self.assertRaises(UnsafeArchive):
            self.extract(make_zip({"a.txt": "a" * 600_000, "b.txt": "b" * 600_000}, compress=zipfile.ZIP_STORED),
                         max_total_bytes=1_000_000)

    def test_ignored_folders_skipped(self):
        stats, dest = self.extract(make_zip({"app.py": "x", "node_modules/lib/index.js": "y", "venv/bin/a": "z"}))
        self.assertFalse((dest / "node_modules").exists())
        self.assertEqual(stats["extracted"], 1)

    def test_not_a_zip(self):
        from app.ingest.zipsafe import UnsafeArchive
        with self.assertRaises(UnsafeArchive):
            self.extract(b"this is not a zip")


class GithubUrlTests(IsolatedTest):
    def test_valid(self):
        from app.ingest.github import parse_github_url
        for url, repo in [("https://github.com/pallets/flask", "flask"), ("https://github.com/a-b/c.d.git", "c.d"),
                          ("https://github.com/x/y/", "y"), ("https://github.com/x/y/tree/main/src", "y")]:
            self.assertEqual(parse_github_url(url).repo, repo)

    def test_invalid_hosts_and_schemes(self):
        from app.ingest.github import IngestError, parse_github_url
        for url in ["http://github.com/a/b", "https://gitlab.com/a/b", "https://github.com.evil.com/a/b",
                    "https://user:pass@github.com/a/b", "https://github.com:8443/a/b", "file:///etc/passwd",
                    "https://github.com/a", "https://127.0.0.1/a/b", "https://github.com/a/b/../../c", "", "github.com/a/b",
                    "https://github.com/a/b?x=1&url=http://169.254.169.254"]:
            if "?" in url:
                self.assertEqual(parse_github_url(url).repo, "b")   # query string is dropped, host still github.com
                continue
            with self.assertRaises(IngestError, msg=url):
                parse_github_url(url)


class WalkAndInventoryTests(IsolatedTest):
    def test_walk_skips_and_counts(self):
        from app.ingest.workspace import walk
        d = self.write_project({"app.py": "x=1\n", "logo.png": "\x89PNG", "dist/bundle.js": "a",
                                "vendor.min.js": "x" * 10, "notes.xyz": "?", "package-lock.json": "{}"})
        cov = walk(d).coverage()
        self.assertEqual(cov["analyzed"], 1)
        reasons = " ".join(cov["reasons"])
        for r in ("binary", "generated", "unsupported", "lockfile", "ignored folder"):
            self.assertIn(r, reasons)

    def test_symlinks_not_followed(self):
        from app.ingest.workspace import walk
        d = self.write_project({"app.py": "x=1\n"})
        try:
            os.symlink("/etc", d / "etc-link")
            os.symlink("/etc/hostname", d / "host.py")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not supported here")
        files = {f.path: f for f in walk(d).files}
        self.assertNotIn("etc-link/hostname", files)
        self.assertEqual(files["host.py"].skipped_reason, "symlink (not followed)")

    def test_inventory_marks_unknown_and_detected(self):
        from app.ingest.workspace import walk
        from app.inventory.inventory import build_inventory
        root = Path(__file__).resolve().parent.parent / "demo_repo"
        inv, prof, deps, roles = build_inventory(root, walk(root), "demo")
        self.assertEqual(inv["frameworks"]["status"], "detected")
        self.assertIn("Flask", inv["frameworks"]["value"])
        self.assertIn("Express", inv["frameworks"]["value"])
        self.assertEqual(inv["tests"]["status"], "not_detected")
        self.assertEqual(inv["routes"]["status"], "unknown")   # filled after indexing
        self.assertTrue(prof["collects_personal_data"])
        self.assertTrue(any(d.name == "pyyaml" and d.version == "5.3" for d in deps))
        self.assertEqual(roles["shopapp/routes/orders.py"], "route")

    def test_single_file_and_demo_prepare(self):
        from app import db
        from app.ingest.github import IngestError
        from app.ingest.workspace import prepare, src_dir
        pid = db.insert("projects", {"name": "f", "source_type": "file"})
        up = self._tmp / "upload.bin"
        up.write_text("print('hi')\n")
        prepare(pid, "file", upload_path=up, filename="../../evil name.py")
        self.assertTrue((src_dir(pid) / "evil_name.py").is_file())
        with self.assertRaises(IngestError):
            prepare(pid, "file", upload_path=up, filename="malware.exe")
        pid2 = db.insert("projects", {"name": "d", "source_type": "demo"})
        prepare(pid2, "demo")
        self.assertTrue((src_dir(pid2) / "app.py").is_file())
