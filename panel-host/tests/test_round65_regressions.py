# -*- coding: utf-8 -*-
"""Round 65: 404 release-asset window is transient; a
candidate URL stalling received=0 does not kill the other
candidates."""
import os
import sys
import unittest
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import app as panel  # noqa: E402


class Transient404Test(unittest.TestCase):
    def test_404_is_transient(self):
        exc = urllib.error.HTTPError(
            "https://github.com/x", 404, "Not Found", None, None)
        self.assertTrue(panel._is_transient_download_error(exc))


class CandidateBudgetTest(unittest.TestCase):
    def test_zero_byte_deadline_moves_to_next_candidate(self):
        calls = []
        orig_bytes = panel._download_update_bytes
        orig_urls = panel._update_zip_candidate_urls

        def fake_bytes(url, *a, **kw):
            calls.append(url)
            if len(calls) == 1:
                raise panel._UpdateDownloadError(
                    "deadline", received=0, download_deadline=True)
            return b"zip-bytes"

        panel._download_update_bytes = fake_bytes
        panel._update_zip_candidate_urls = lambda status: [
            "https://github.com/a", "https://github.com/b"]
        try:
            out = panel._download_update_zip({"sha256": ""})
        finally:
            panel._download_update_bytes = orig_bytes
            panel._update_zip_candidate_urls = orig_urls
        self.assertEqual(out, b"zip-bytes")
        self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
