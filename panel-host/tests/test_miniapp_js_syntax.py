# -*- coding: utf-8 -*-
"""Mini app page JS must parse: a literal newline inside a JS string
once killed the whole script and the app sat on the loading card."""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import miniapp  # noqa: E402


class MiniAppJsSyntaxTest(unittest.TestCase):
    def test_page_script_parses_and_never_hangs_silently(self):
        html = miniapp.page_html("main")
        scripts = re.findall(r"<script>(.*?)</script>", html, re.S)
        self.assertTrue(scripts)
        js = scripts[-1]
        # No raw newline inside a double-quoted JS string literal.
        self.assertNotIn('"+p.username+"\n', js)
        self.assertIn('cache:"no-store"', js)
        self.assertIn("ورود طول کشید", js)  # watchdog error
        self.assertIn("تلاش دوباره", js)
        node = shutil.which("node")
        if node:
            with tempfile.NamedTemporaryFile(
                    "w", suffix=".js", delete=False) as fh:
                fh.write(js)
                path = fh.name
            try:
                proc = subprocess.run(
                    [node, "--check", path],
                    capture_output=True, text=True, timeout=30)
                self.assertEqual(proc.returncode, 0, proc.stderr)
            finally:
                os.unlink(path)

    def test_miniapp_url_is_versioned_for_cache_busting(self):
        class App:
            cfg = {"central_url": "https://panel.example.com"}
        url = miniapp.miniapp_url(App(), None, miniapp.MAIN)
        self.assertIn("/miniapp?v=", url)
        self.assertTrue(url.endswith(miniapp.master.PANEL_VERSION))


if __name__ == "__main__":
    unittest.main()
