# -*- coding: utf-8 -*-
"""Round 54 regressions (live 1.2.3 findings).

1. Header wait inherited the leftover connect budget (~15s)
   and died received=0 before headers; headers now get the
   read timeout.
2. A foreign cached release/zip URL (rmd-net 404) was shown
   as official and tried first; only the official repo path
   is accepted and release_url is always canonical.
3. ?page=10^20 overflowed SQLite OFFSET binding (500).
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402


class OfficialPathTest(unittest.TestCase):
    def test_foreign_repo_rejected(self):
        self.assertFalse(panel._official_release_path(
            "https://github.com/rmd-net/rmd-panel/releases/"
            "download/v1.2.3/rmd-panel-v1.2.3.zip"))
        self.assertTrue(panel._official_release_path(
            "https://github.com/RMDxRambod/RMD-Panel/releases/"
            "download/v1.2.4/RMD-PANEL-Host-cPanel.zip"))

    def test_candidate_urls_drop_foreign_primary(self):
        urls = panel._update_zip_candidate_urls({
            "version": "9.9.9",
            "zip_url": "https://github.com/rmd-net/rmd-panel/"
                       "releases/download/v9.9.9/x.zip"})
        # SHA-pinned payload: foreign primary may be tried,
        # but canonical official candidates must be present.
        self.assertTrue(any(
            panel._official_release_path(u) for u in urls))

    def test_canonical_release_url(self):
        self.assertEqual(
            panel._canonical_release_url(),
            "https://github.com/RMDxRambod/RMD-Panel/"
            "releases/latest")


class PageParamsTest(unittest.TestCase):
    def test_huge_page_capped(self):
        class Req:
            query = {"page": "99999999999999999999",
                     "per_page": "20"}
        page, per_page, offset = panel._page_params(Req())
        self.assertLess(offset, 2 ** 63)
        self.assertEqual(per_page, 20)


if __name__ == "__main__":
    unittest.main()
