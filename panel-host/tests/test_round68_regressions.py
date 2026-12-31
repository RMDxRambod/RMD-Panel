# -*- coding: utf-8 -*-
"""Round 68 regressions.

1. A stored/manual gateway update_url had no official-repo
   validation: a stale foreign URL stayed in the DB, showed
   in the modal and re-delivered every heartbeat to 404.
2. The admin "check" POST fetched GitHub inline (six legs
   at up to 45s) and held a worker into a LiteSpeed 503.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import app as panel  # noqa: E402


class OfficialNodeUpdateURLTest(unittest.TestCase):
    def test_official_binary_accepted(self):
        self.assertTrue(panel._official_node_update_url(
            "https://github.com/RMDxRambod/RMD-Panel/releases/"
            "download/v1.2.19/rmd-panel-linux-amd64", "1.2.19"))
        self.assertTrue(panel._official_node_update_url(
            "https://github.com/RMDxRambod/RMD-Panel/releases/"
            "download/v1.2.19/rmd-panel-linux-arm64", "v1.2.19"))

    def test_foreign_repo_refused(self):
        self.assertFalse(panel._official_node_update_url(
            "https://github.com/rambood66/RMD-PANEL/releases/"
            "download/v1.2.19/rmd-panel-linux-amd64", "1.2.19"))

    def test_tag_mismatch_and_wrong_asset_refused(self):
        self.assertFalse(panel._official_node_update_url(
            "https://github.com/RMDxRambod/RMD-Panel/releases/"
            "download/v1.2.18/rmd-panel-linux-amd64", "1.2.19"))
        self.assertFalse(panel._official_node_update_url(
            "https://github.com/RMDxRambod/RMD-Panel/releases/"
            "download/v1.2.19/RMD-PANEL-Host-cPanel.zip",
            "1.2.19"))


class CheckPostIsBackgroundTest(unittest.TestCase):
    def test_check_action_kicks_background(self):
        src = open(os.path.join(
            os.path.dirname(os.path.dirname(
                os.path.abspath(__file__))), "app.py"),
            encoding="utf-8").read()
        self.assertIn('_kick_update_check(app, force=True)', src)
        self.assertNotIn(
            '_st = panel_update_status(app, conn, force=True)',
            src)


if __name__ == "__main__":
    unittest.main()
