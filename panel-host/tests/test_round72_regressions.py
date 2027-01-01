# -*- coding: utf-8 -*-
"""Round 72: python-direct update lane, stale latest, .part."""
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

class Round72(unittest.TestCase):
    def test_python_direct_before_proxy(self):
        forces = []
        def fake_urlopen(req, timeout=10, read_timeout=None, force_proxy=False, deadline_at=None):
            forces.append(force_proxy)
            if not force_proxy:
                raise OSError("direct timed out")
            return FakeResp(b'{"version":"9.9.9"}')
        with mock.patch.object(panel, "_ambient_proxy_present",
                               lambda: True), \
             mock.patch.object(panel, "_curl_update_open",
                               side_effect=OSError("curl timed out")), \
             mock.patch.object(panel, "_update_urlopen", fake_urlopen):
            out = panel._download_update_bytes(
                URL, 65536, max_attempts=2, backoff_seconds=0,
                overall_deadline_seconds=30, sleep_fn=lambda s: None)
        self.assertIn(b"9.9.9", out)
        self.assertEqual(forces, [False, True])

    def test_stale_and_checking_flags(self):
        src = open(os.path.join(os.path.dirname(panel.__file__),
                                "app.py"), encoding="utf-8").read()
        self.assertIn('cached["stale"]', src)
        self.assertIn('cached["check_in_progress"]', src)
        # Round 75: lane sequence, python-proxy last.
        self.assertIn('"python-proxy"', src)

if __name__ == "__main__":
    unittest.main()
