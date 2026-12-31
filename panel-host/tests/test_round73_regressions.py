# -*- coding: utf-8 -*-
"""Round 73: curl-direct lane, metadata budget, sums dedup."""
import io, os, sys, unittest
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app as panel

URL = ("https://github.com/RMDxRambod/RMD-Panel/releases/"
       "latest/download/panel-version.json")

class FakeResp(io.BytesIO):
    status = 200
    headers = {}
    def geturl(self): return URL

class Round73(unittest.TestCase):
    def test_second_curl_lane_is_noproxy(self):
        calls = []
        def fake_curl(url, headers, deadline, max_bytes, noproxy=False, **kw):
            calls.append(noproxy)
            if not noproxy:
                raise TimeoutError("dead proxy in Passenger env")
            return FakeResp(b'{"version":"9.9.9"}')
        # Round 75: curl-direct only differs when a proxy is
        # in the env; pin that so the lane exists.
        with mock.patch.object(panel, "_ambient_proxy_present",
                               lambda: True), \
             mock.patch.object(panel, "_curl_update_open", fake_curl):
            out = panel._download_update_bytes(
                URL, 65536, max_attempts=2, backoff_seconds=0,
                overall_deadline_seconds=30, sleep_fn=lambda s: None)
        self.assertIn(b"9.9.9", out)
        self.assertEqual(calls, [False, True])

    def test_metadata_budget_floor(self):
        self.assertGreaterEqual(
            panel._UPDATE_FETCH_DEADLINE_SECONDS, 90)

    def test_sums_fetched_once_on_failure(self):
        fetched = []
        def fake_fetch(url, limit, opener=None):
            fetched.append(url)
            if url.endswith("panel-version.json"):
                return b'{"version":"99.0.0"}'
            raise OSError("network down")
        with mock.patch.object(panel, "_fetch_update_bytes", fake_fetch), \
             mock.patch.object(panel, "_touch_update_lock", lambda: None):
            panel.fetch_panel_update()
        sums = [u for u in fetched if u.endswith("SHA256SUMS.txt")
                and "/download/v" in u]
        self.assertLessEqual(len(sums), 1)

if __name__ == "__main__":
    unittest.main()
