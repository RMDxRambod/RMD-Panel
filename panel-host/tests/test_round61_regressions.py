# -*- coding: utf-8 -*-
"""Round 61 regressions (panel-host Python)."""
import os
import sys
import unittest
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import app as panel  # noqa: E402


class RestBoolTest(unittest.TestCase):
    def test_full_vocabulary_single_definition(self):
        for v in (True, 1, "1", "true", "TRUE", "yes", "on"):
            self.assertIs(panel._rest_bool(v), True, v)
        for v in (False, 0, "0", "false", "FALSE", "no", "off"):
            self.assertIs(panel._rest_bool(v), False, v)
        # float must not read as True (toggle inversion guard)
        self.assertIsNone(panel._rest_bool(1.0))
        self.assertIsNone(panel._rest_bool("maybe"))


class ForceProxyTest(unittest.TestCase):
    def test_force_proxy_skips_direct_lane(self):
        handlers_seen = []

        class FakeOpener:
            def open(self, req, timeout=None):
                return "via-proxy"

        def fake_build(*handlers):
            handlers_seen.append(handlers)
            return FakeOpener()

        req = urllib.request.Request(
            "https://github.com/RMDxRambod/RMD-Panel/releases/"
            "download/v1.2.11/RMD-PANEL-Host-cPanel.zip")
        with mock.patch.object(
                panel.urllib.request, "build_opener",
                side_effect=fake_build), \
                mock.patch.object(
                    panel.urllib.request, "getproxies",
                    return_value={
                        "https": "http://proxy.example:3128"}):
            self.assertEqual(
                panel._update_urlopen(
                    req, timeout=15, read_timeout=60,
                    force_proxy=True),
                "via-proxy")
        # exactly one opener built: the proxy lane, no direct try
        self.assertEqual(len(handlers_seen), 1)


class SourceGuardsTest(unittest.TestCase):
    def test_round61_guards_present(self):
        root = os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))
        src = open(os.path.join(root, "app.py"),
                   encoding="utf-8").read()
        self.assertIn("_proxy_next[0] = True", src)
        self.assertIn("force_proxy=_force", src)
        # single _rest_bool definition
        self.assertEqual(src.count("def _rest_bool("), 1)


if __name__ == "__main__":
    unittest.main()
