# -*- coding: utf-8 -*-
"""Round 50 regressions.

1. Update discovery tries direct latest/download assets
   first; a trickling api.github.com leg must not delay it.
2. Pre-update backup skips nested manual archives and
   screenshots left in the install tree.
3. Fetch/download budgets fail a trickle fast.

Run from panel-host/:
  python3 -m unittest tests.test_round50_regressions -v
"""
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import app as panel  # noqa: E402


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def geturl(self):
        return ""


class DirectFetchFirstTest(unittest.TestCase):
    def test_direct_assets_before_api(self):
        sha = hashlib.sha256(b"zip").hexdigest()
        seen = []

        def opener(url, headers=None):
            seen.append(url)
            if url.endswith("panel-version.json"):
                return _Resp(json.dumps(
                    {"version": "9.9.9"}).encode())
            if url.endswith("SHA256SUMS.txt"):
                return _Resp(("%s  %s\n" % (
                    sha, panel.PANEL_ZIP_ASSET)).encode())
            raise AssertionError("API must not be called: " + url)

        status = panel.fetch_panel_update(opener=opener)
        self.assertEqual(status["version"], "9.9.9")
        self.assertEqual(status["sha256"], sha)
        self.assertTrue(all(
            "api.github.com" not in u for u in seen))

    def test_budgets_fail_trickle_fast(self):
        self.assertLessEqual(
            panel._UPDATE_FETCH_DEADLINE_SECONDS, 15)
        self.assertGreaterEqual(
            panel._UPDATE_DOWNLOAD_MIN_BPS, 16384)


class BackupSkipsArchivesTest(unittest.TestCase):
    def test_backup_skips_nested_archives(self):
        tmp = tempfile.mkdtemp(prefix="rmd-r50-")
        self.addCleanup(lambda: __import__("shutil").rmtree(
            tmp, ignore_errors=True))
        install = os.path.join(tmp, "panel-host")
        os.makedirs(os.path.join(install, "screenshots"))
        for name, data in (
                ("app.py", b"PANEL_VERSION='1'\n"),
                ("dns_sales.py", b"# x\n"),
                ("miniapp.py", b"# x\n"),
                ("before-manual.tgz", b"z" * 1000),
                ("old.zip", b"z" * 1000),
                (os.path.join("screenshots", "a.png"),
                 b"z" * 1000)):
            with open(os.path.join(install, name), "wb") as fh:
                fh.write(data)

        class _App:
            cfg = {"db_path": os.path.join(
                tmp, "panel-data", "panel.db")}

            def now(self):
                return 1234567890

        os.makedirs(os.path.join(tmp, "panel-data"))
        path = panel._create_update_backup(_App(), install)
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
        self.assertIn("app.py", names)
        self.assertNotIn("before-manual.tgz", names)
        self.assertNotIn("old.zip", names)
        self.assertFalse(any(
            n.startswith("screenshots/") for n in names))


if __name__ == "__main__":
    unittest.main()


class ThemeRawTextTest(unittest.TestCase):
    def test_raw_text_tags_cannot_swallow_form(self):
        for tag in ("plaintext", "xmp", "textarea",
                    "noembed", "noframes"):
            clean, _removed = panel.sanitize_theme_html(
                "<body><%s>junk" % tag)
            self.assertNotIn("<%s" % tag, clean, tag)


class CachedZipNoMetaTest(unittest.TestCase):
    def test_zip_without_meta_is_found(self):
        tmp = tempfile.mkdtemp(prefix="rmd-r50-cache-")
        self.addCleanup(lambda: __import__("shutil").rmtree(
            tmp, ignore_errors=True))
        payload = b"verified-zip-bytes"
        sha = hashlib.sha256(payload).hexdigest()

        class _App:
            cfg = {"db_path": os.path.join(
                tmp, "panel-data", "panel.db")}

            def now(self):
                return 1234567890

        app = _App()
        cache = panel._update_cache_dir(app)
        os.makedirs(cache)
        with open(os.path.join(
                cache, "9.9.9-%s.zip" % sha[:16]), "wb") as fh:
            fh.write(payload)
        found = panel._cached_update_status(app)
        self.assertIsNotNone(found)
        self.assertEqual(found["version"], "9.9.9")
        self.assertEqual(found["sha256"], sha)
